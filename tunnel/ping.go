package tunnel

import (
	"context"
	"crypto/rand"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	E "github.com/sagernet/sing/common/exceptions"
)

type PingType string

const (
	PingTSMP PingType = "TSMP"
	PingICMP PingType = "ICMP"
)

type PingResult struct {
	Latency     time.Duration
	PeerAPIPort uint16
}

type pingID struct {
	target netip.Addr
	kind   PingType
	nonce  [8]byte
}

type pingTable struct {
	access  sync.Mutex
	pending map[pingID]chan uint16
}

func (t *Tunnel) Ping(ctx context.Context, target netip.Addr, kind PingType) (PingResult, error) {
	source := t.network.Load().localAddress(target)
	if !source.IsValid() {
		return PingResult{}, E.New("no local address for ", target)
	}
	id := pingID{target: target, kind: kind}
	rand.Read(id.nonce[:])
	var packet []byte
	switch kind {
	case PingTSMP:
		packet = ipPacket(source, target, tsmp, append([]byte{'p'}, id.nonce[:]...))
	case PingICMP:
		message := make([]byte, 16)
		copy(message[4:8], id.nonce[:4])
		copy(message[8:], id.nonce[:])
		if source.Is4() {
			echo := header.ICMPv4(message)
			echo.SetType(header.ICMPv4Echo)
			echo.SetChecksum(header.ICMPv4Checksum(echo, 0))
			packet = ipPacket(source, target, icmp4, message)
		} else {
			echo := header.ICMPv6(message)
			echo.SetType(header.ICMPv6EchoRequest)
			echo.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
				Header: echo,
				Src:    source.AsSlice(),
				Dst:    target.AsSlice(),
			}))
			packet = ipPacket(source, target, icmp6, message)
		}
	default:
		return PingResult{}, E.New("unknown ping type ", kind)
	}
	result := make(chan uint16, 1)
	t.pings.access.Lock()
	t.pings.pending[id] = result
	t.pings.access.Unlock()
	defer func() {
		t.pings.access.Lock()
		delete(t.pings.pending, id)
		t.pings.access.Unlock()
	}()
	start := time.Now()
	if len(t.WritePackets([][]byte{packet})) != 0 {
		return PingResult{}, E.New("no route to ", target)
	}
	select {
	case port := <-result:
		return PingResult{Latency: time.Since(start), PeerAPIPort: port}, nil
	case <-ctx.Done():
		return PingResult{}, ctx.Err()
	case <-t.device.Wait():
		return PingResult{}, net.ErrClosed
	}
}

func (table *pingTable) handleEchoReply(p *packet) bool {
	return !p.more && len(p.transport) >= 16 && table.complete(pingID{p.source.Addr(), PingICMP, [8]byte(p.transport[8:16])}, 0)
}

func (table *pingTable) complete(id pingID, port uint16) bool {
	table.access.Lock()
	result, found := table.pending[id]
	delete(table.pending, id)
	table.access.Unlock()
	if found {
		result <- port
	}
	return found
}
