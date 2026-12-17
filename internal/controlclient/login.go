package controlclient

import (
	"context"
	"time"

	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"
)

func (s *Session) register(ctx context.Context, interactive bool) {
	privateKey := s.profile.NodeKey()
	request := RegisterRequest{
		Hostinfo:  &s.options.Hostinfo,
		Ephemeral: s.options.Ephemeral,
	}
	if privateKey.IsZero() || interactive {
		if !privateKey.IsZero() {
			request.OldNodeKey = privateKey.Public()
		}
		privateKey = key.NewNode()
		if !interactive {
			request.AuthKey = s.options.AuthKey
		}
	}
	request.NodeKey = privateKey.Public()
	var retry backoff
	for ctx.Err() == nil {
		response, err := s.Client.Register(ctx, request)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			s.options.Logger.Warn(E.Cause(err, "register Tailscale node"))
			if !retry.wait(ctx, err) {
				return
			}
			continue
		}
		switch {
		case response.NodeKeyExpired:
			s.maps.stop()
			s.registered = nil
			if !sendEvent(ctx, s.events, KeyExpired{}) {
				return
			}
			request.OldNodeKey = request.NodeKey
			privateKey = key.NewNode()
			request.NodeKey = privateKey.Public()
			request.Followup = ""
		case response.AuthURL != "":
			if request.Followup != response.AuthURL && !sendEvent(ctx, s.events, LoginRequired{URL: response.AuthURL}) {
				return
			}
			request.Followup = response.AuthURL
			request.AuthKey = ""
			retry = 0
		default:
			s.maps.stop()
			if privateKey != s.profile.NodeKey() {
				s.info.Store(nil)
				user := response.Login
				user.ID = response.User.ID
				if err := s.profile.Register(privateKey, user); err != nil {
					s.options.Logger.Error(E.Cause(err, "save node identity"))
				}
			}
			s.registered = &Registered{NodeKey: privateKey, MachineAuthorized: response.MachineAuthorized}
			sendEvent(ctx, s.events, *s.registered)
			return
		}
	}
}

func (s *Session) expire(ctx context.Context) error {
	privateKey := s.profile.NodeKey()
	if privateKey.IsZero() {
		return nil
	}
	_, err := s.Client.Register(ctx, RegisterRequest{
		Hostinfo:  &s.options.Hostinfo,
		NodeKey:   privateKey.Public(),
		Ephemeral: s.options.Ephemeral,
		Expiry:    time.Unix(1, 0),
	})
	return err
}

func (s *Session) Logout(ctx context.Context) (bool, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	if err := s.expire(ctx); err != nil {
		return false, err
	}
	s.stopWorkers()
	s.registered = nil
	s.info.Store(nil)
	err := s.profile.Logout()
	s.Login(true)
	if err != nil {
		return true, E.Cause(err, "clear node identity")
	}
	return true, nil
}
