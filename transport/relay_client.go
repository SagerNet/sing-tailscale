package transport

import (
	"encoding/binary"
	"slices"
	"time"

	"github.com/sagernet/sing-tailscale/key"
)

type relayClient struct {
	allocator  key.NodePublic
	requested  time.Time
	generation uint32
	binding    *relayBinding
}

type relayBinding struct {
	relayEndpoint
	generation uint32
	shared     key.Shared
	deadline   time.Time
	answer     discoMessage
}

func (p *peerSet) requestRelay(peer *peerState, now time.Time) []discoMessage {
	if now.Sub(peer.relay.requested) < 10*time.Second || peer.relay.binding != nil && now.Before(peer.relay.binding.deadline) {
		return nil
	}
	var server *peerState
	for _, candidate := range p.byNode {
		if !candidate.RelayTarget || candidate.disco.IsZero() || candidate == peer {
			continue
		}
		if server == nil || candidate.best.fresh(now) && (!server.best.fresh(now) || candidate.best.latency < server.best.latency) {
			server = candidate
		}
	}
	if server == nil {
		return nil
	}
	peer.relay = relayClient{allocator: server.Key, requested: now, generation: newGeneration()}
	payload := append([]byte{discoAllocate, 0}, p.publicKey[:]...)
	payload = append(payload, peer.disco[:]...)
	payload = binary.BigEndian.AppendUint32(payload, peer.relay.generation)
	return []discoMessage{server.message(path{region: server.HomeDERP}, payload)}
}

func (t *Transport) handleRelayMessage(sender *peerState, source path, typ byte, data []byte, now time.Time) []discoMessage {
	p := t.peers
	if typ == discoAllocate {
		if t.relay == nil || !sender.Relay || len(data) < 68 {
			return nil
		}
		clients := [2]key.DiscoPublic{key.DiscoPublic(data), key.DiscoPublic(data[32:])}
		if !slices.Contains(clients[:], sender.disco) || clients[0] == clients[1] {
			return nil
		}
		endpoint, ok := t.relay.allocate(clients, now)
		if !ok {
			return nil
		}
		reply := append([]byte{discoAllocated, 0}, data[64:68]...)
		return []discoMessage{sender.message(source, endpoint.appendTo(reply))}
	}
	if p.disableRelayClient {
		return nil
	}
	var generation uint32
	switch typ {
	case discoAllocated:
		if len(data) < 4 || !sender.RelayTarget {
			return nil
		}
		generation = binary.BigEndian.Uint32(data)
		data = data[4:]
	case discoCallMeMaybeVia:
	default:
		return nil
	}
	endpoint, ok := parseRelayEndpoint(data)
	if !ok {
		return nil
	}
	remote := endpoint.remote(p.publicKey)
	peer := sender
	if typ == discoAllocated {
		peer = nil
		for _, candidate := range p.byDisco[remote] {
			if candidate.relay.allocator == sender.Key && candidate.relay.generation == generation {
				peer = candidate
				break
			}
		}
		if peer == nil {
			return nil
		}
	} else if remote != peer.disco {
		return nil
	}
	if peer.best.fresh(now) && peer.best.vni == 0 {
		return nil
	}
	var messages []discoMessage
	if typ == discoAllocated {
		via := append([]byte{discoCallMeMaybeVia, 0}, data...)
		messages = append(messages, peer.message(path{region: peer.HomeDERP}, via))
	}
	current := peer.relay.binding
	if current != nil && current.server == endpoint.server && current.serial >= endpoint.serial && now.Before(current.deadline) {
		return messages
	}
	shared, err := p.privateKey.Shared(endpoint.server)
	if err != nil {
		return nil
	}
	peer.relay.binding = &relayBinding{relayEndpoint: endpoint, shared: shared}
	peer.relay.binding.restart(now)
	return append(messages, p.bindRelay(peer)...)
}

func (b *relayBinding) restart(now time.Time) {
	b.generation = newGeneration()
	b.deadline = now.Add(min(b.bindLifetime, 30*time.Second))
	b.answer = discoMessage{}
}

func (p *peerSet) bindRelay(peer *peerState) []discoMessage {
	b := peer.relay.binding
	if b.answer.payload != nil {
		return []discoMessage{b.answer, p.ping(peer, b.answer.destination, nil)}
	}
	payload := make([]byte, 74)
	payload[0] = discoBind
	binary.BigEndian.PutUint32(payload[2:], b.vni)
	binary.BigEndian.PutUint32(payload[6:], b.generation)
	copy(payload[10:], peer.disco[:])
	messages := make([]discoMessage, 0, len(b.addresses))
	for _, address := range b.addresses {
		messages = append(messages, discoMessage{
			shared:      b.shared,
			destination: path{address: address, vni: b.vni},
			payload:     payload,
			control:     true,
		})
	}
	return messages
}

func (t *Transport) receiveRelayControl(source path, packet []byte) {
	server := key.DiscoPublic(packet[len(discoMagic):])
	p := t.peers
	p.access.Lock()
	var messages []discoMessage
	for _, peer := range p.byNode {
		binding := peer.relay.binding
		if binding == nil || binding.server != server || binding.vni != source.vni || !slices.Contains(binding.addresses, source.address) || time.Now().After(binding.deadline) {
			continue
		}
		payload, ok := binding.shared.Open(packet[discoHeader:])
		if !ok || len(payload) < 74 || payload[0] != discoChallenge || binary.BigEndian.Uint32(payload[2:]) != source.vni || binary.BigEndian.Uint32(payload[6:]) != binding.generation || key.DiscoPublic(payload[10:]) != peer.disco {
			break
		}
		payload[0] = discoAnswer
		binding.answer = discoMessage{shared: binding.shared, destination: source, payload: payload, control: true}
		messages = p.bindRelay(peer)
		break
	}
	p.access.Unlock()
	t.sendDisco(messages)
}
