package transport

import (
	"context"
	"crypto/rand"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tailscale/peer"
)

const (
	discoveryInterval = 3 * time.Second
	pathLifetime      = 10 * time.Second
	activeLifetime    = 45 * time.Second
	probeTimeout      = 5 * time.Second
)

type path struct {
	address netip.AddrPort
	vni     uint32
	region  int
}

type route struct {
	path
	confirmed time.Time
	latency   time.Duration
}

func (r route) fresh(now time.Time) bool {
	return r.address.IsValid() && now.Sub(r.confirmed) < pathLifetime
}

type peerState struct {
	*peer.Config
	disco  key.DiscoPublic
	shared key.Shared
	pathState
}

type pathState struct {
	best          route
	lastActive    time.Time
	lastDiscovery time.Time
	lastReverse   time.Time
	relay         relayClient
}

func (p *peerState) confirm(candidate route) {
	best := p.best
	if !best.fresh(candidate.confirmed) || candidate.path == best.path {
		p.best = candidate
		return
	}
	viaRelay := candidate.vni != 0
	if viaRelay != (best.vni != 0) {
		if !viaRelay {
			p.best = candidate
		}
		return
	}
	if candidate.latency < best.latency {
		p.best = candidate
	}
}

type probe struct {
	peer   *peerState
	target path
	sent   time.Time
	result chan<- PingResult
}

type peerSet struct {
	access             sync.Mutex
	privateKey         key.DiscoPrivate
	publicKey          key.DiscoPublic
	disableRelayClient bool
	nodeKey            key.NodePublic
	byNode             map[key.NodePublic]*peerState
	byDisco            map[key.DiscoPublic][]*peerState
	pending            map[[12]byte]probe
}

func (p *peerSet) update(peers []peer.Config, disableRelay bool) {
	p.access.Lock()
	defer p.access.Unlock()
	next := make(map[key.NodePublic]*peerState, len(peers))
	for i := range peers {
		info := &peers[i]
		peer := p.byNode[info.Key]
		if peer == nil {
			peer = &peerState{}
		}
		if peer.Config == nil || peer.DiscoKey != info.DiscoKey {
			p.replaceDisco(peer, info.DiscoKey)
		} else if !slices.Equal(peer.Endpoints, info.Endpoints) {
			peer.lastDiscovery = time.Time{}
			if best := peer.best; best.vni == 0 && slices.Contains(peer.Endpoints, best.address) && !slices.Contains(info.Endpoints, best.address) {
				peer.best = route{}
			}
		}
		if disableRelay && !p.disableRelayClient {
			peer.relay = relayClient{}
			if peer.best.vni != 0 {
				peer.best = route{}
			}
		}
		peer.Config = info
		next[info.Key] = peer
	}
	for node, old := range p.byNode {
		if next[node] == nil {
			p.replaceDisco(old, key.DiscoPublic{})
		}
	}
	p.disableRelayClient = disableRelay
	p.byNode = next
}

func (p *peerSet) replaceDisco(peer *peerState, disco key.DiscoPublic) {
	if !peer.disco.IsZero() {
		previous := p.byDisco[peer.disco]
		index := slices.Index(previous, peer)
		previous = slices.Delete(previous, index, index+1)
		if len(previous) == 0 {
			delete(p.byDisco, peer.disco)
		} else {
			p.byDisco[peer.disco] = previous
		}
	}
	peer.disco = key.DiscoPublic{}
	peer.shared = key.Shared{}
	p.resetPeer(peer)
	if disco.IsZero() {
		return
	}
	shared, err := p.privateKey.Shared(disco)
	if err != nil {
		return
	}
	peer.disco = disco
	peer.shared = shared
	p.byDisco[disco] = append(p.byDisco[disco], peer)
}

func (p *peerSet) resetPeer(peer *peerState) {
	peer.pathState = pathState{}
	maps.DeleteFunc(p.pending, func(_ [12]byte, candidate probe) bool {
		return candidate.peer == peer
	})
}

func (p *peerSet) invalidate() {
	p.access.Lock()
	defer p.access.Unlock()
	clear(p.pending)
	now := time.Now()
	for _, peer := range p.byNode {
		peer.best.confirmed = time.Time{}
		peer.lastDiscovery = time.Time{}
		peer.lastReverse = time.Time{}
		binding := peer.relay.binding
		if binding != nil && (now.Before(binding.deadline) || peer.best.vni != 0 && now.Sub(peer.lastActive) < activeLifetime) {
			binding.restart(now)
		}
	}
}

func (p *peerSet) ping(peer *peerState, destination path, result chan<- PingResult) discoMessage {
	var tx [12]byte
	rand.Read(tx[:])
	p.pending[tx] = probe{peer: peer, target: destination, sent: time.Now(), result: result}
	payload := append([]byte{discoPing, 0}, tx[:]...)
	return peer.message(destination, append(payload, p.nodeKey[:]...))
}

func (t *Transport) maintain(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if t.bind.active.Load() == nil {
				continue
			}
			t.sendDisco(t.peers.maintain(now, t.NetworkInfo().Endpoints))
		}
	}
}

func (p *peerSet) maintain(now time.Time, local []netip.AddrPort) []discoMessage {
	p.access.Lock()
	defer p.access.Unlock()
	for id, probe := range p.pending {
		if now.Sub(probe.sent) >= probeTimeout {
			delete(p.pending, id)
		}
	}
	var messages []discoMessage
	for _, peer := range p.byNode {
		if binding := peer.relay.binding; binding != nil && !peer.best.fresh(now) && now.Before(binding.deadline) {
			messages = append(messages, p.bindRelay(peer)...)
		}
		if now.Sub(peer.lastActive) < activeLifetime && now.Sub(peer.lastDiscovery) >= discoveryInterval {
			messages = append(messages, p.discover(peer, now, local, nil)...)
		}
	}
	return messages
}
