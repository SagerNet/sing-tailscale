package transport

import (
	"context"
	"net/netip"
	"sync"

	"github.com/sagernet/sing-tailscale/internal/portmap"
)

func (env Environment) mappingConfig(sockets sockets) portmap.Config {
	port := sockets[0].localPort
	if env.DefaultGateway == nil || port == 0 {
		return portmap.Config{}
	}
	gateway := env.DefaultGateway()
	if !gateway.Is4() {
		return portmap.Config{}
	}
	iface, err := env.InterfaceFinder.ByAddr(gateway)
	if err != nil {
		return portmap.Config{}
	}
	for _, prefix := range iface.Addresses {
		if prefix.Contains(gateway) {
			return portmap.Config{
				Local:   netip.AddrPortFrom(prefix.Addr(), port),
				Gateway: gateway,
			}
		}
	}
	return portmap.Config{}
}

type portMapper struct {
	config  portmap.Config
	updates chan portmap.Mapping
	cancel  context.CancelFunc
	wait    sync.WaitGroup
}

func (m *portMapper) update(ctx context.Context, env Environment, config portmap.Config) {
	if m.config == config {
		return
	}
	m.close()
	if !config.Local.IsValid() {
		return
	}
	socket, err := env.listen(ctx, "udp4", netip.AddrPortFrom(config.Local.Addr(), 0))
	if err != nil {
		env.Logger.Debug("open port mapper: ", err)
		return
	}
	m.config = config
	ctx, m.cancel = context.WithCancel(ctx)
	m.updates = make(chan portmap.Mapping, 1)
	m.wait.Go(func() { portmap.Run(ctx, config, socket.conn, env.Dialer, m.updates) })
}

func (m *portMapper) close() {
	if m.cancel != nil {
		m.cancel()
		m.wait.Wait()
		*m = portMapper{}
	}
}
