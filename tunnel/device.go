package tunnel

import (
	"net/netip"
	"os"
	"slices"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/wireguard-go/conn"
	"github.com/sagernet/wireguard-go/device"
	wgTun "github.com/sagernet/wireguard-go/tun"
)

type linkDevice struct {
	tunnel *Tunnel
	mtu    int
	events chan wgTun.Event
}

func (d *linkDevice) File() *os.File {
	return nil
}

func (d *linkDevice) Read([]byte, []wgTun.ReadPacket) (int, error) {
	<-d.events
	return 0, os.ErrClosed
}

func (d *linkDevice) MTU() (int, error) {
	return d.mtu, nil
}

func (d *linkDevice) Name() (string, error) {
	return "sing-tailscale", nil
}

func (d *linkDevice) Events() <-chan wgTun.Event {
	return d.events
}

func (d *linkDevice) BatchSize() int {
	return conn.IdealBatchSize
}

func (d *linkDevice) Close() error {
	close(d.events)
	return nil
}

func (d *linkDevice) Write(packets [][]byte, offset int) (int, error) {
	t := d.tunnel
	n := t.network.Load()
	batch := make([]*buf.Buffer, 0, len(packets))
	for _, data := range packets {
		p, valid := parsePacket(data[offset:])
		if !valid || owns(n.addresses, p.source.Addr()) {
			continue
		}
		peer := n.byDevice[t.device.AllowedIPs().LookupFromPacket(netip.Addr{}, p.source.Addr(), nil)]
		if peer == nil {
			continue
		}
		peer.traffic.rx.Add(int64(len(data) - offset))
		if target := p.destination.Addr(); target == peer.masquerade(target) {
			local := n.localAddress(target)
			if !local.IsValid() {
				continue
			}
			p.rewriteAddress(false, local)
		}
		if !t.accept(n, peer, &p) {
			continue
		}
		buffer := buf.As(data)
		buffer.Advance(offset)
		batch = append(batch, buffer)
	}
	if len(batch) > 0 {
		if err := t.writeInbound(batch); err != nil {
			return 0, err
		}
	}
	return len(packets), nil
}

func (t *Tunnel) WritePackets(packets [][]byte) (unmatched [][]byte) {
	n := t.network.Load()
	refs := make([]device.InputPacketRef, len(packets))
	batch := make([]*device.InputPacketRef, 0, len(packets))
	for i, data := range packets {
		p, valid := parsePacket(data)
		if !valid {
			continue
		}
		peer := n.byDevice[t.device.AllowedIPs().LookupFromPacket(p.source.Addr(), p.destination.Addr(), data)]
		if peer == nil || owns(n.addresses, p.destination.Addr()) {
			unmatched = append(unmatched, data)
			continue
		}
		if p.protocol == udp && !p.continuation {
			t.filter.udp.Store(udpFlow{p.destination, p.source}, peer.Key)
		}
		if source := peer.masquerade(p.source.Addr()); source.IsValid() && owns(n.addresses, p.source.Addr()) {
			p.rewriteAddress(true, source)
		}
		peer.traffic.tx.Add(int64(len(data)))
		refs[i] = device.InputPacketRef{
			Destination:  p.network.DestinationAddressSlice(),
			PacketSlices: packets[i : i+1],
		}
		batch = append(batch, &refs[i])
	}
	for _, ref := range t.device.InputPackets(batch) {
		unmatched = append(unmatched, ref.PacketSlices[0])
	}
	return unmatched
}

func (n *network) localAddress(remote netip.Addr) netip.Addr {
	return common.Find(n.addresses, func(prefix netip.Prefix) bool {
		return prefix.Addr().BitLen() == remote.BitLen()
	}).Addr()
}

func owns(addresses []netip.Prefix, address netip.Addr) bool {
	return slices.ContainsFunc(addresses, func(prefix netip.Prefix) bool {
		return prefix.Addr() == address
	})
}
