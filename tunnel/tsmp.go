package tunnel

import (
	"encoding/binary"

	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/wireguard-go/device"
)

func (t *Tunnel) discoAdvertisement(publicKey device.NoisePublicKey) []byte {
	n := t.network.Load()
	p := n.peers[key.NodePublic(publicKey)]
	if p == nil || !p.AdvertiseDiscoKey {
		return nil
	}
	for _, prefix := range p.Addresses {
		target := prefix.Addr()
		source := n.localAddress(target)
		if !source.IsValid() {
			continue
		}
		if masked := p.masquerade(source); masked.IsValid() {
			source = masked
		}
		message := [33]byte{'a'}
		copy(message[1:], t.discoKey[:])
		return ipPacket(source, target, tsmp, message[:])
	}
	return nil
}

func (t *Tunnel) handleTSMP(peer *peerState, p *packet) {
	payload := p.transport
	if len(payload) == 0 {
		return
	}
	switch payload[0] {
	case 'p':
		if len(payload) >= 9 {
			response := [11]byte{'o'}
			copy(response[1:9], payload[1:9])
			binary.BigEndian.PutUint16(response[9:], t.peerAPIPort)
			t.WritePackets([][]byte{ipPacket(p.destination.Addr(), p.source.Addr(), tsmp, response[:])})
		}
	case 'o':
		if len(payload) >= 9 {
			var peerAPIPort uint16
			if len(payload) >= 11 {
				peerAPIPort = binary.BigEndian.Uint16(payload[9:])
			}
			t.pings.complete(pingID{p.source.Addr(), PingTSMP, [8]byte(payload[1:9])}, peerAPIPort)
		}
	case 'a':
		if len(payload) >= 33 && t.onDiscoKey != nil {
			t.onDiscoKey(peer.Key, key.DiscoPublic(payload[1:33]))
		}
	}
}

func (t *Tunnel) reject(p *packet) {
	message := [7]byte{'!', p.protocol, 'A'}
	binary.BigEndian.PutUint16(message[3:], p.source.Port())
	binary.BigEndian.PutUint16(message[5:], p.destination.Port())
	t.WritePackets([][]byte{ipPacket(p.destination.Addr(), p.source.Addr(), tsmp, message[:])})
}
