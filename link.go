package tailscale

import (
	"slices"

	"github.com/sagernet/sing-tailscale/internal/engine"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tailscale/transport"
	E "github.com/sagernet/sing/common/exceptions"
)

func (n *node) watch(privateKey key.NodePrivate) error {
	if n.session == nil {
		disco := key.NewDisco()
		session, err := engine.New(engine.Options{
			Transport: transport.Options{
				Environment:                n.runtime.Environment,
				Context:                    n.ctx,
				PrivateKey:                 privateKey,
				DiscoKey:                   disco,
				ListenPort:                 n.options.ListenPort,
				RelayServerPort:            n.options.RelayServerPort,
				RelayServerStaticEndpoints: n.options.RelayServerStaticEndpoints,
				AppName:                    n.runtime.Hostinfo.App,
				OnNetworkChange: func(info transport.NetworkInfo) {
					n.control.SetNetworkInfo(info.NetInfo, info.Endpoints, info.EndpointTypes)
				},
			},
			MTU:          n.options.MTU,
			PeerAPIPort:  n.runtime.PeerAPIPort,
			WriteInbound: n.runtime.WriteInbound,
		})
		if err != nil {
			return E.Cause(err, "create tunnel")
		}
		n.nodeKey = privateKey.Public()
		n.discoKey = disco.Public()
		n.session = session
	}
	n.control.Watch(n.discoKey, n.view.exitID())
	return nil
}

func (n *node) suspend() {
	if n.state == StateStopped {
		return
	}
	n.pending, n.retry = nil, nil
	if n.session != nil {
		if err := n.session.Suspend(); err != nil {
			n.runtime.Logger.Warn(E.Cause(err, "suspend tunnel"))
		}
		device := n.device
		device.Suspended = true
		if err := n.configure(device); err != nil {
			n.runtime.Logger.Error(E.Cause(err, "suspend interface"))
		}
	}
	if n.manualLogin {
		n.control.StopWatch()
		n.transition(StateStarting, nil)
		return
	}
	n.control.Stop()
	n.authURL = ""
	n.transition(StateStopped, nil)
}

func (n *node) leave() {
	n.pending, n.retry = nil, nil
	n.view = emptyView()
	if n.session != nil {
		if err := n.session.Close(); err != nil {
			n.runtime.Logger.Warn(E.Cause(err, "close tunnel"))
		}
		n.session = nil
	}
	if err := n.configure(InterfaceConfig{}); err != nil {
		n.runtime.Logger.Error(E.Cause(err, "clear interface"))
	}
}

func (n *node) configure(config InterfaceConfig) error {
	if n.runtime.Configure == nil || n.device.Suspended == config.Suspended && slices.Equal(n.device.Addresses, config.Addresses) && slices.Equal(n.device.Routes, config.Routes) {
		return nil
	}
	if err := n.runtime.Configure(config); err != nil {
		return err
	}
	n.device = config
	return nil
}

func (n *node) rebind() error {
	if err := n.session.BindUpdate(); err != nil {
		return err
	}
	next := n.view
	if err := n.updateLocalRoutes(&next); err != nil {
		return err
	}
	if next.excluded != n.view.excluded {
		n.view = next
		n.notify()
	}
	return nil
}

func (n *node) updateLocalRoutes(view *networkView) error {
	if !n.options.ExitNodeAllowLANAccess {
		return nil
	}
	prefixes := n.session.NetworkInfo().LocalPrefixes
	if slices.Equal(prefixes, n.local) {
		return nil
	}
	if exit := view.ExitNode; exit != nil {
		var err error
		view.excluded, err = view.exitExclusions(prefixes)
		if err != nil {
			return err
		}
		allowed, err := view.allowedIPs(exit)
		if err != nil {
			return err
		}
		n.session.SetAllowedIPs(exit.Key, allowed)
	}
	n.local = prefixes
	return nil
}
