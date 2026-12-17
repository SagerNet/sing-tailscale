package sshpolicy

import (
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

func (d *Decision) Recheck(final *control.SSHAction, fresh *Decision, now time.Time) error {
	action := fresh.Action
	switch {
	case action.Reject:
		return E.New("rule changed from accept to reject")
	case action.Accept && action.HoldAndDelegate != "":
		return E.New("malformed action: both accept and hold-and-delegate")
	case !action.Accept && action.HoldAndDelegate == "":
		return E.New("malformed action: neither accept, reject, nor hold-and-delegate")
	case fresh.LocalUser != d.LocalUser:
		return E.New("local user changed from ", d.LocalUser, " to ", fresh.LocalUser)
	}
	for _, pattern := range d.AcceptEnv {
		if !slices.Contains(fresh.AcceptEnv, pattern) && (strings.ContainsAny(pattern, "*?") || !fresh.AllowsEnv(pattern)) {
			return E.New("accept-env pattern removed")
		}
	}
	effective := action
	if !action.Accept {
		if d.Action.Accept && !expired(d.Expires, now) {
			return E.New("rule changed from accept to hold-and-delegate")
		}
		effective = final
	}
	oldRecorders, oldFailure := d.Recording(final)
	freshRecorders, freshFailure := fresh.Recording(effective)
	if recordersChanged(oldRecorders, freshRecorders) {
		return E.New("session recording obligation changed")
	}
	if common.PtrValueOrDefault(oldFailure) != common.PtrValueOrDefault(freshFailure) {
		return E.New("recording-failure policy changed")
	}
	switch {
	case final.AllowLocalPortForwarding && !effective.AllowLocalPortForwarding:
		return E.New("local port forwarding revoked")
	case final.AllowRemotePortForwarding && !effective.AllowRemotePortForwarding:
		return E.New("remote port forwarding revoked")
	case final.AllowAgentForwarding && !effective.AllowAgentForwarding:
		return E.New("agent forwarding revoked")
	case effective.SessionDuration != 0 && (final.SessionDuration == 0 || effective.SessionDuration < final.SessionDuration):
		return E.New("session duration cap shortened from ", final.SessionDuration, " to ", effective.SessionDuration)
	}
	return nil
}

func recordersChanged(old, fresh []netip.AddrPort) bool {
	if len(old) != len(fresh) {
		return true
	}
	counts := make(map[netip.AddrPort]int, len(old))
	for _, recorder := range old {
		counts[recorder]++
	}
	for _, recorder := range fresh {
		if counts[recorder] == 0 {
			return true
		}
		counts[recorder]--
	}
	return false
}
