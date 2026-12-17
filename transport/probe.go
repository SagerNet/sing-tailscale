package transport

import (
	"cmp"
	"context"
	"crypto/rand"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-tailscale/derp"
	"github.com/sagernet/sing-tailscale/stun"
)

type stunClient struct {
	access  sync.Mutex
	pending map[[12]byte]stunRequest
}

type stunRequest struct {
	server netip.AddrPort
	reply  chan netip.AddrPort
}

func newSTUNClient() stunClient {
	return stunClient{pending: make(map[[12]byte]stunRequest)}
}

func (n *stunClient) receive(source netip.AddrPort, packet []byte) {
	tx, mapped, err := stun.ParseResponse(packet)
	if err != nil {
		return
	}
	n.access.Lock()
	request, ok := n.pending[tx]
	if ok && request.server == source {
		delete(n.pending, tx)
		request.reply <- mapped
	}
	n.access.Unlock()
}

func (n *stunClient) probe(ctx context.Context, sockets sockets, server netip.AddrPort) measurement {
	socket := sockets.forAddr(server.Addr()).conn
	if socket == nil {
		return measurement{}
	}
	var tx [12]byte
	rand.Read(tx[:])
	packet := stun.Request(tx)
	reply := make(chan netip.AddrPort, 1)
	n.access.Lock()
	n.pending[tx] = stunRequest{server: server, reply: reply}
	n.access.Unlock()
	defer func() {
		n.access.Lock()
		delete(n.pending, tx)
		n.access.Unlock()
	}()
	start := time.Now()
	if _, err := socket.WriteToUDPAddrPort(packet, server); err != nil {
		return measurement{}
	}
	select {
	case mapped := <-reply:
		return measurement{server: server, mapped: mapped, latency: time.Since(start)}
	case <-ctx.Done():
		return measurement{}
	}
}

func (n *networkSurvey) measureSTUN(active *binding, regions []*derp.Region) []measurement {
	ctx, cancel := context.WithTimeout(active.ctx, 1500*time.Millisecond)
	defer cancel()
	var wait sync.WaitGroup
	var access sync.Mutex
	var results []measurement
	for _, region := range regions {
		for _, node := range region.Nodes {
			if node.STUNPort < 0 {
				continue
			}
			wait.Go(func() {
				addresses, err := node.Addresses(ctx, n.env.Lookup)
				if err != nil {
					return
				}
				for _, ip := range addresses {
					destination := netip.AddrPortFrom(ip, uint16(cmp.Or(node.STUNPort, 3478)))
					wait.Go(func() {
						result := n.stun.probe(ctx, active.sockets, destination)
						if result.mapped.IsValid() {
							result.region = region.RegionID
							access.Lock()
							results = append(results, result)
							access.Unlock()
						}
					})
				}
			})
			break
		}
	}
	wait.Wait()
	return results
}

func (n *networkSurvey) measureHTTPS(parent context.Context, regions []*derp.Region) map[int]float64 {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	var wait sync.WaitGroup
	var access sync.Mutex
	scores := make(map[int]float64)
	for _, region := range regions {
		for _, node := range region.Nodes {
			if node.STUNOnly {
				continue
			}
			wait.Go(func() {
				latency, err := n.derp.Probe(ctx, node)
				if err == nil {
					access.Lock()
					scores[region.RegionID] = latency.Seconds()
					access.Unlock()
				}
			})
			break
		}
	}
	wait.Wait()
	return scores
}
