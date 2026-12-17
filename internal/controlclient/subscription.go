package controlclient

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"sync"
	"time"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/internal/tailnetlock"
	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"
)

type subscription struct {
	*Session
	nodeKey  key.NodePublic
	discoKey key.DiscoPublic
}

func (s *Session) subscribe(ctx context.Context, discoKey key.DiscoPublic) bool {
	ctx, cancel := context.WithCancel(ctx)
	sub := subscription{Session: s, nodeKey: s.profile.NodeKey().Public(), discoKey: discoKey}
	updates := make(chan Event)
	var workers sync.WaitGroup
	workers.Go(func() {
		sub.poll(ctx, updates)
	})
	workers.Go(func() {
		sub.advertise(ctx)
	})
	defer func() {
		cancel()
		workers.Wait()
	}()

	var network *control.NetworkMap
	var expiry <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return false
		case event := <-updates:
			switch update := event.(type) {
			case MapUpdated:
				network = update.Network
			case AccessRevoked:
				s.clearEndpoints()
				sendEvent(ctx, s.events, update)
				return false
			case LockFailed:
				s.clearEndpoints()
				network, expiry = nil, nil
				if !sendEvent(ctx, s.events, update) {
					return false
				}
				continue
			}
		case <-expiry:
		}
		now := time.Now()
		self := network.Self
		if self.Expired || !self.KeyExpiry.IsZero() && !self.KeyExpiry.After(now) {
			sendEvent(ctx, s.events, KeyExpired{})
			return true
		}
		s.registered.MachineAuthorized = self.MachineAuthorized
		if !self.MachineAuthorized {
			s.clearEndpoints()
		}
		effective, next := expirePeers(network, now)
		expiry = nil
		if !next.IsZero() {
			expiry = time.After(time.Until(next))
		}
		if !sendEvent(ctx, s.events, MapUpdated{Network: effective}) {
			return false
		}
	}
}

func (s *subscription) request() MapRequest {
	host := s.options.Hostinfo
	host.ExitNodeID = *s.exit.Load()
	request := MapRequest{NodeKey: s.nodeKey, DiscoKey: s.discoKey, Hostinfo: &host}
	if report := s.info.Load(); report != nil {
		request.Endpoints = report.endpoints
		request.EndpointTypes = report.endpointTypes
		host.NetInfo = &report.info
	}
	return request
}

func (s *subscription) poll(ctx context.Context, updates chan<- Event) {
	var retry backoff
	for {
		first := true
		err := s.Client.Watch(ctx, s.request(), func(network *control.NetworkMap) error {
			retry = 0
			if first {
				if err := s.profile.Update(network); err != nil {
					s.options.Logger.Error(E.Cause(err, "save Tailscale profile"))
				}
				if s.info.Load() != nil {
					s.notify()
				}
				first = false
			}
			if !sendEvent(ctx, updates, MapUpdated{Network: network}) {
				return ctx.Err()
			}
			return nil
		})
		if ctx.Err() != nil {
			return
		}
		if response, ok := errors.AsType[*HTTPError](err); ok &&
			(response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden) {
			sendEvent(ctx, updates, AccessRevoked{})
			return
		}
		if errors.Is(err, tailnetlock.ErrUnverified) {
			if !sendEvent(ctx, updates, LockFailed{Err: err}) {
				return
			}
		} else {
			s.options.Logger.Warn(E.Cause(err, "receive network map"))
		}
		if !retry.wait(ctx, err) {
			return
		}
	}
}

func (s *subscription) advertise(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.changes:
		}
		var retry backoff
		for {
			updateCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			err := s.Client.Update(updateCtx, s.request())
			cancel()
			if err == nil {
				break
			}
			if ctx.Err() != nil {
				return
			}
			s.options.Logger.Warn(E.Cause(err, "publish endpoints"))
			if !retry.wait(ctx, err) {
				return
			}
		}
	}
}

func expirePeers(network *control.NetworkMap, now time.Time) (*control.NetworkMap, time.Time) {
	next := network.Self.KeyExpiry
	result := network
	for id, peer := range network.Peers {
		if peer.Expired || peer.KeyExpiry.IsZero() {
			continue
		}
		if peer.KeyExpiry.After(now) {
			if next.IsZero() || peer.KeyExpiry.Before(next) {
				next = peer.KeyExpiry
			}
			continue
		}
		if result == network {
			updated := *network
			updated.Peers = maps.Clone(network.Peers)
			result = &updated
		}
		expired := *peer
		expired.Expired = true
		result.Peers[id] = &expired
	}
	return result, next
}
