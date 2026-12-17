package tailscale

import (
	"context"
	"net/netip"
	"time"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/internal/controlclient"
	"github.com/sagernet/sing-tailscale/internal/engine"
	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"
)

type node struct {
	ctx     context.Context
	options Options
	runtime StartOptions
	control *controlclient.Session
	publish func(Snapshot, *engine.Session)

	state       string
	authURL     string
	manualLogin bool
	lockError   error
	view        networkView
	exit        string

	session  *engine.Session
	nodeKey  key.NodePublic
	discoKey key.DiscoPublic
	device   InterfaceConfig
	local    []netip.Prefix

	retry   <-chan time.Time
	pending controlclient.Event
}

func (n *node) run(c *Client) {
	defer close(c.done)
	defer func() {
		n.control.Stop()
		n.leave()
		n.authURL = ""
		n.transition(StateStopped, nil)
	}()
	if n.state == StateStarting {
		n.control.Login(false)
	}
	for {
		select {
		case <-n.ctx.Done():
			return
		case request := <-c.changes:
			err := request.ctx.Err()
			if err == nil {
				err = request.apply(n)
			}
			request.result <- err
		case event := <-n.control.Events():
			n.handle(event, c.suspended.Load())
		case <-n.retry:
			n.handle(n.pending, c.suspended.Load())
		case <-c.wake:
			if c.suspended.Load() {
				n.suspend()
			} else if n.state == StateStopped {
				n.login(false)
			}
		case <-c.rebind:
			if n.state == StateRunning {
				if err := n.rebind(); err != nil {
					n.runtime.Logger.Warn(E.Cause(err, "rebind tunnel"))
				}
			}
		}
	}
}

func (n *node) transition(state string, lockError error) {
	n.state, n.lockError = state, lockError
	n.notify()
}

func (n *node) notify() {
	var active *engine.Session
	if n.state == StateRunning {
		active = n.session
	}
	snapshot := Snapshot{State: n.state, AuthURL: n.authURL, LockError: n.lockError, networkView: n.view}
	if n.authURL != "" {
		snapshot.State = StateNeedsLogin
	}
	n.publish(snapshot, active)
}

func (n *node) login(interactive bool) {
	n.pending, n.retry = nil, nil
	n.manualLogin = interactive
	n.authURL = ""
	if n.state != StateRunning {
		n.transition(StateStarting, nil)
	}
	n.control.Login(interactive)
}

func (n *node) handle(event controlclient.Event, suspended bool) {
	n.pending, n.retry = nil, nil
	var err error
	switch update := event.(type) {
	case controlclient.LoginRequired:
		n.authURL = update.URL
		n.notify()
		if n.runtime.OnBrowseURL != nil {
			n.runtime.OnBrowseURL(update.URL)
		}
	case controlclient.Registered:
		if n.session != nil && n.nodeKey != update.NodeKey.Public() {
			n.leave()
		}
		n.manualLogin = false
		n.authURL = ""
		if suspended {
			n.suspend()
			return
		}
		if !update.MachineAuthorized {
			n.revoke(StateNeedsMachineAuth, nil)
		} else {
			n.transition(StateStarting, nil)
		}
		err = n.watch(update.NodeKey)
	case controlclient.MapUpdated:
		if suspended {
			n.suspend()
			return
		}
		if !update.Network.Self.MachineAuthorized {
			n.revoke(StateNeedsMachineAuth, nil)
			return
		}
		err = n.apply(update.Network, n.exit, true)
		if err == nil {
			n.transition(StateRunning, nil)
		}
	case controlclient.KeyExpired, controlclient.AccessRevoked:
		n.leave()
		n.transition(StateStarting, nil)
	case controlclient.LockFailed:
		n.runtime.Logger.Error(update.Err)
		n.revoke(StateNeedsTailnetLock, update.Err)
	}
	if err != nil {
		n.runtime.Logger.Error(err)
		n.pending = event
		n.retry = time.After(5 * time.Second)
	}
}

func (n *node) revoke(state string, err error) {
	n.view = emptyView()
	if n.session != nil {
		if suspendErr := n.session.Suspend(); suspendErr != nil {
			n.runtime.Logger.Warn(E.Cause(suspendErr, "suspend tunnel"))
		}
		if clearErr := n.session.Update(engine.Config{}); clearErr != nil {
			n.runtime.Logger.Error(E.Cause(clearErr, "clear unauthorized node"))
		}
	}
	if clearErr := n.configure(InterfaceConfig{}); clearErr != nil {
		n.runtime.Logger.Error(E.Cause(clearErr, "clear interface"))
	}
	n.transition(state, err)
}

func (n *node) apply(network *control.NetworkMap, exit string, online bool) error {
	next, err := compile(network, preferences{
		acceptRoutes: n.options.AcceptRoutes,
		advertised:   n.runtime.Hostinfo.RoutableIPs,
		exit:         exit,
		local:        n.local,
	}, n.view.DNS)
	if err != nil {
		return E.Cause(err, "compile network map")
	}
	if online {
		if err = n.session.Update(next.session); err != nil {
			return E.Cause(err, "configure tunnel")
		}
		if err = n.configure(next.device); err != nil {
			return E.Cause(err, "configure interface")
		}
		if n.state != StateRunning {
			if err = n.session.Resume(); err != nil {
				return E.Cause(err, "start tunnel")
			}
			if err = n.updateLocalRoutes(&next.view); err != nil {
				return err
			}
		}
	}
	n.view = next.view
	n.exit = exit
	n.control.SetExitNode(n.view.exitID())
	return nil
}

func (s *networkView) exitID() string {
	if s.ExitNode != nil {
		return s.ExitNode.StableID
	}
	return ""
}
