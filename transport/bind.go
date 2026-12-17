package transport

import (
	"cmp"
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/wireguard-go/conn"
)

type Bind struct {
	transport *Transport
	port      uint16
	active    atomic.Pointer[binding]
}

var _ conn.Bind = (*Bind)(nil)

type binding struct {
	ctx      context.Context
	cancel   context.CancelFunc
	sockets  sockets
	inbox    chan datagram
	local    localNetwork
	waitHome func() bool
}

func (b *Bind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	t := b.transport
	t.lifecycle.Lock()
	defer t.lifecycle.Unlock()
	if t.cancel == nil {
		return nil, 0, net.ErrClosed
	}
	if b.active.Load() != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	sockets, err := t.env.listenPair(t.ctx, cmp.Or(port, b.port))
	if err != nil {
		return nil, 0, E.Cause(err, "listen for peer traffic")
	}
	ctx, cancel := context.WithCancel(t.ctx)
	active := &binding{
		ctx:     ctx,
		cancel:  cancel,
		sockets: sockets,
		inbox:   make(chan datagram, 128),
		local:   readLocalNetwork(t.env.InterfaceFinder, sockets),
	}
	if pending := t.derp.PendingHome(); pending != nil {
		deadline := time.Now().Add(N.DefaultFallbackDelay)
		active.waitHome = sync.OnceValue(func() bool {
			select {
			case <-pending:
			case <-ctx.Done():
			case <-time.After(time.Until(deadline)):
			}
			return ctx.Err() == nil
		})
	}
	t.peers.invalidate()
	b.active.Store(active)
	t.network.rebind(active)
	receivers := []conn.ReceiveFunc{active.readDERP}
	for _, socket := range sockets {
		if socket.conn != nil {
			receivers = append(receivers, t.readUDP(ctx, socket.conn))
		}
	}
	return receivers, sockets.port(), nil
}

func (b *Bind) Interrupt() {
	if active := b.active.Load(); active != nil {
		active.cancel()
	}
}

func (b *Bind) Close() error {
	b.transport.lifecycle.Lock()
	defer b.transport.lifecycle.Unlock()
	b.close()
	return nil
}

func (b *Bind) close() {
	if active := b.active.Swap(nil); active != nil {
		active.cancel()
		active.sockets.close()
	}
}

func (b *Bind) BatchSize() int {
	return 1
}

func (b *Bind) SetMark(uint32) error {
	return nil
}

func (b *Bind) SetReservedForEndpoint(netip.AddrPort, [3]byte) {
}
