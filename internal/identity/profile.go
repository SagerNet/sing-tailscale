package identity

import (
	"context"
	"strings"
	"sync/atomic"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/internal/tailnetlock"
	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"
)

const DefaultServerURL = "https://controlplane.tailscale.com"

type Profile struct {
	MachineKey key.MachinePrivate
	nodeKey    atomic.Pointer[key.NodePrivate]
	lock       tailnetlock.Identity
	state      *state
}

func Open(ctx context.Context, directory, server string) (*Profile, *tailnetlock.Authority, error) {
	p := new(Profile)
	var profileID string
	var privateKey key.NodePrivate
	if directory != "" {
		state, err := readState(ctx, directory, controlURL(server))
		if err != nil {
			return nil, nil, err
		}
		p.state = state
		profileID = state.id
		if data := state.entries["_machinekey"]; len(data) != 0 {
			if err = p.MachineKey.UnmarshalText(data); err != nil {
				return nil, nil, E.Cause(err, "decode machine key")
			}
		}
		p.lock = state.config.Identity
		privateKey = state.config.PrivateNodeKey
	}
	if p.MachineKey.IsZero() {
		p.MachineKey = key.NewMachine()
	}
	p.nodeKey.Store(&privateKey)
	authority, err := p.lock.Open(ctx, directory, profileID, p.saveDisallowed)
	if err != nil {
		return nil, nil, E.Cause(err, "open Tailnet Lock authority")
	}
	return p, authority, nil
}

func controlURL(server string) string {
	server = strings.TrimRight(server, "/")
	if server == "" || server == "https://login.tailscale.com" {
		return DefaultServerURL
	}
	return server
}

func (p *Profile) NodeKey() key.NodePrivate {
	return *p.nodeKey.Load()
}

func (p *Profile) Register(privateKey key.NodePrivate, user control.UserProfile) error {
	p.nodeKey.Store(&privateKey)
	s := p.state
	if s == nil {
		return nil
	}
	s.config.PrivateNodeKey = privateKey
	s.config.Identity = p.lock
	if user.LoginName != "" {
		s.config.UserProfile = user
	}
	s.entries["_machinekey"], _ = p.MachineKey.MarshalText()
	return s.save()
}

func (p *Profile) Update(network *control.NetworkMap) error {
	s := p.state
	if s == nil || s.config.NodeID == network.Self.StableID {
		return nil
	}
	s.config.NodeID = network.Self.StableID
	if user, ok := network.UserProfiles[network.Self.User]; ok {
		s.config.UserProfile = user
	}
	return s.save()
}

func (p *Profile) Logout() error {
	p.nodeKey.Store(new(key.NodePrivate))
	s := p.state
	if s == nil {
		return nil
	}
	delete(s.entries, "_current-profile")
	delete(s.entries, "profile-"+s.id)
	delete(s.profiles, s.id)
	s.config = config{}
	return s.write()
}

func (p *Profile) saveDisallowed(ids []string) error {
	p.lock.DisallowedTKAStateIDs = ids
	if p.state == nil {
		return nil
	}
	p.state.config.DisallowedTKAStateIDs = ids
	return p.state.save()
}
