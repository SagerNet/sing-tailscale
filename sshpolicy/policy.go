package sshpolicy

import (
	"net/netip"
	"slices"
	"time"

	"github.com/sagernet/sing-tailscale/control"
	E "github.com/sagernet/sing/common/exceptions"
)

type Request struct {
	Self    *control.Node
	Peer    *control.Node
	Profile control.UserProfile
	Source  netip.Addr
	SSHUser string
	NonRoot bool
}

type Decision struct {
	Action    *control.SSHAction
	LocalUser string
	AcceptEnv []string
	Expires   time.Time
}

func Match(policy *control.SSHPolicy, request Request, now time.Time) (*Decision, error) {
	if policy == nil {
		return nil, E.New("no SSH policy")
	}
	var userMismatch bool
	for i := range policy.Rules {
		rule := &policy.Rules[i]
		if expired(rule.RuleExpires, now) || !slices.ContainsFunc(rule.Principals, request.matches) {
			continue
		}
		decision := &Decision{Action: &rule.Action, Expires: rule.RuleExpires}
		if rule.Action.Reject {
			return decision, nil
		}
		localUser, explicit := rule.SSHUsers[request.SSHUser]
		if !explicit {
			localUser = rule.SSHUsers["*"]
		}
		if localUser == "=" {
			if !request.NonRoot {
				userMismatch = true
				continue
			}
			localUser = request.SSHUser
		}
		if localUser == "" {
			userMismatch = true
			continue
		}
		decision.LocalUser = localUser
		if request.Self.HasCap("ssh-env-vars") {
			decision.AcceptEnv = rule.AcceptEnv
		}
		return decision, nil
	}
	if userMismatch {
		return nil, E.New("tailnet policy does not permit the requested user")
	}
	return nil, E.New("no matching SSH rule")
}

func (r Request) matches(principal control.SSHPrincipal) bool {
	return principal.Any ||
		principal.Node != "" && principal.Node == r.Peer.StableID ||
		principal.NodeIP.IsValid() && principal.NodeIP == r.Source ||
		principal.UserLogin != "" && principal.UserLogin == r.Profile.LoginName
}

func expired(expires, now time.Time) bool {
	return !expires.IsZero() && !now.Before(expires)
}

func (d *Decision) Recording(final *control.SSHAction) ([]netip.AddrPort, *control.SSHRecorderFailureAction) {
	if len(final.Recorders) > 0 {
		return final.Recorders, final.OnRecordingFailure
	}
	return d.Action.Recorders, d.Action.OnRecordingFailure
}
