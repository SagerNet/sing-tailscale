package transport

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	discoMagic  = "TS💬"
	discoHeader = len(discoMagic) + 32

	discoPing           = 1
	discoPong           = 2
	discoCallMeMaybe    = 3
	discoBind           = 4
	discoChallenge      = 5
	discoAnswer         = 6
	discoCallMeMaybeVia = 7
	discoAllocate       = 8
	discoAllocated      = 9
)

func isDisco(packet []byte) bool {
	return len(packet) >= discoHeader+24+16+2 && string(packet[:len(discoMagic)]) == discoMagic
}

func sealDisco(public key.DiscoPublic, shared key.Shared, payload []byte) []byte {
	packet := make([]byte, 0, discoHeader+24+16+len(payload))
	packet = append(packet, discoMagic...)
	packet = append(packet, public[:]...)
	return append(packet, shared.Seal(payload)...)
}

func appendAddress(packet []byte, address netip.AddrPort) []byte {
	ip := address.Addr().As16()
	packet = append(packet, ip[:]...)
	return binary.BigEndian.AppendUint16(packet, address.Port())
}

func parseAddresses(data []byte) []netip.AddrPort {
	var addresses []netip.AddrPort
	for len(data) >= 18 {
		ip := netip.AddrFrom16([16]byte(data)).Unmap()
		port := binary.BigEndian.Uint16(data[16:])
		if port != 0 && (ip.IsGlobalUnicast() || ip.IsLoopback()) {
			addresses = append(addresses, netip.AddrPortFrom(ip, port))
		}
		data = data[18:]
	}
	return addresses
}

type discoMessage struct {
	node        key.NodePublic
	shared      key.Shared
	destination path
	payload     []byte
	control     bool
}

func (p *peerState) message(destination path, payload []byte) discoMessage {
	return discoMessage{node: p.Key, shared: p.shared, destination: destination, payload: payload}
}

func (t *Transport) sendDisco(messages []discoMessage) {
	for _, message := range messages {
		packet := sealDisco(t.peers.publicKey, message.shared, message.payload)
		dst := message.destination
		if !dst.address.IsValid() {
			t.derp.Send(dst.region, message.node, packet)
			continue
		}
		if dst.vni != 0 {
			packet = encodeGeneve(packet, 0, dst.vni, protocolDisco, message.control)
		}
		if active := t.bind.active.Load(); active != nil {
			active.sockets.write(packet, dst.address)
		}
	}
}

type PingResult struct {
	Latency      time.Duration
	Endpoint     netip.AddrPort
	VNI          uint32
	DERPRegionID int
}

func (t *Transport) Ping(ctx context.Context, node key.NodePublic) (PingResult, error) {
	active := t.bind.active.Load()
	if active == nil {
		return PingResult{}, net.ErrClosed
	}
	result := make(chan PingResult, 1)
	if !t.discover(node, result) {
		return PingResult{}, E.New("peer does not support discovery")
	}
	select {
	case pong := <-result:
		return pong, nil
	case <-ctx.Done():
		return PingResult{}, ctx.Err()
	case <-active.ctx.Done():
		return PingResult{}, net.ErrClosed
	case <-time.After(probeTimeout):
		return PingResult{}, context.DeadlineExceeded
	}
}

func (t *Transport) Discover(node key.NodePublic) {
	t.discover(node, nil)
}

func (t *Transport) discover(node key.NodePublic, result chan<- PingResult) bool {
	p := t.peers
	p.access.Lock()
	messages := p.discover(p.byNode[node], time.Now(), t.NetworkInfo().Endpoints, result)
	p.access.Unlock()
	t.sendDisco(messages)
	return len(messages) != 0
}

func (p *peerSet) discover(peer *peerState, now time.Time, local []netip.AddrPort, result chan<- PingResult) []discoMessage {
	if peer == nil || peer.disco.IsZero() {
		return nil
	}
	previous := peer.lastDiscovery
	peer.lastDiscovery = now
	fresh := peer.best.fresh(now)
	var messages []discoMessage
	if fresh {
		messages = append(messages, p.ping(peer, peer.best.path, result))
		if peer.best.vni == 0 {
			return messages
		}
	}
	if peer.best.address.IsValid() && peer.best.vni == 0 && !slices.Contains(peer.Endpoints, peer.best.address) {
		messages = append(messages, p.ping(peer, peer.best.path, result))
	}
	for _, address := range peer.Endpoints {
		messages = append(messages, p.ping(peer, path{address: address}, result))
	}
	derpPath := path{region: peer.HomeDERP}
	if result != nil && !fresh {
		messages = append(messages, p.ping(peer, derpPath, result))
	}
	payload := []byte{discoCallMeMaybe, 0}
	for _, address := range local {
		payload = appendAddress(payload, address)
	}
	messages = append(messages, peer.message(derpPath, payload))
	if !fresh && !p.disableRelayClient && (len(peer.Endpoints) == 0 || now.Sub(previous) < activeLifetime) {
		messages = append(messages, p.requestRelay(peer, now)...)
	}
	return messages
}

func (t *Transport) receiveDisco(source path, node key.NodePublic, packet []byte) {
	p := t.peers
	disco := key.DiscoPublic(packet[len(discoMagic):])
	p.access.Lock()
	owners := p.byDisco[disco]
	if len(owners) == 0 {
		p.access.Unlock()
		return
	}
	shared := owners[0].shared
	p.access.Unlock()
	payload, ok := shared.Open(packet[discoHeader:])
	if !ok || len(payload) < 2 {
		return
	}
	p.access.Lock()
	messages := t.handleDisco(source, node, disco, payload)
	p.access.Unlock()
	t.sendDisco(messages)
}

func (t *Transport) handleDisco(source path, node key.NodePublic, disco key.DiscoPublic, payload []byte) []discoMessage {
	p := t.peers
	if source.vni != 0 && p.disableRelayClient {
		return nil
	}
	data := payload[2:]
	now := time.Now()
	if payload[0] == discoPong {
		if len(data) < 30 {
			return nil
		}
		tx := [12]byte(data)
		probe, found := p.pending[tx]
		if !found || probe.peer.disco != disco || probe.target.address != source.address || probe.target.vni != source.vni || !node.IsZero() && node != probe.peer.Key {
			return nil
		}
		delete(p.pending, tx)
		latency := now.Sub(probe.sent)
		if source.address.IsValid() {
			probe.peer.confirm(route{path: source, confirmed: now, latency: latency})
		}
		if probe.result != nil {
			result := PingResult{Latency: latency, DERPRegionID: source.region, Endpoint: source.address, VNI: source.vni}
			select {
			case probe.result <- result:
			default:
			}
		}
		return nil
	}
	if node.IsZero() && payload[0] == discoPing {
		if len(data) >= 44 {
			node = key.NodePublic(data[12:])
		}
		if node.IsZero() && len(p.byDisco[disco]) == 1 {
			node = p.byDisco[disco][0].Key
		}
	}
	peer := p.byNode[node]
	if peer == nil || peer.disco != disco {
		return nil
	}
	if payload[0] == discoPing {
		if len(data) < 12 {
			return nil
		}
		observed := source.address
		if source.region != 0 {
			observed = netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 3, 3, 40}), uint16(source.region))
		}
		pong := append([]byte{discoPong, 0}, data[:12]...)
		messages := []discoMessage{peer.message(source, appendAddress(pong, observed))}
		if source.address.IsValid() && (!peer.best.fresh(now) || peer.best.path != source) && now.Sub(peer.lastReverse) >= time.Second {
			peer.lastReverse = now
			messages = append(messages, p.ping(peer, source, nil))
		}
		return messages
	}
	if source.region == 0 || payload[1] != 0 {
		return nil
	}
	if payload[0] == discoCallMeMaybe {
		addresses := common.Uniq(append(parseAddresses(data), peer.Endpoints...))
		messages := make([]discoMessage, 0, len(addresses))
		for _, address := range addresses {
			messages = append(messages, p.ping(peer, path{address: address}, nil))
		}
		return messages
	}
	return t.handleRelayMessage(peer, source, payload[0], data, now)
}
