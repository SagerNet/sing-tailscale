package transport

import (
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"time"

	"github.com/sagernet/sing-tailscale/key"
)

const (
	geneveSize        = 8
	protocolDisco     = 0x7a11
	protocolWireGuard = 0x7a12
)

type geneveHeader struct {
	vni     uint32
	control bool
}

func parseGeneve(packet []byte) (geneveHeader, bool) {
	if len(packet) < geneveSize || packet[0] != 0 {
		return geneveHeader{}, false
	}
	header := geneveHeader{control: packet[1]&0x80 != 0, vni: binary.BigEndian.Uint32(packet[4:]) >> 8}
	switch binary.BigEndian.Uint16(packet[2:]) {
	case protocolDisco:
		return header, isDisco(packet[geneveSize:])
	case protocolWireGuard:
		return header, !header.control && !isDisco(packet[geneveSize:])
	default:
		return geneveHeader{}, false
	}
}

func encodeGeneve(buffer []byte, offset int, vni uint32, protocol uint16, control bool) []byte {
	var frame []byte
	if offset >= geneveSize {
		frame = buffer[offset-geneveSize:]
		clear(frame[:geneveSize])
	} else {
		frame = make([]byte, geneveSize+len(buffer)-offset)
		copy(frame[geneveSize:], buffer[offset:])
	}
	if control {
		frame[1] = 0x80
	}
	binary.BigEndian.PutUint16(frame[2:], protocol)
	binary.BigEndian.PutUint32(frame[4:], vni<<8)
	return frame
}

type relayEndpoint struct {
	server       key.DiscoPublic
	clients      [2]key.DiscoPublic
	serial       uint64
	vni          uint32
	bindLifetime time.Duration
	idleLifetime time.Duration
	addresses    []netip.AddrPort
}

func (r *relayEndpoint) appendTo(payload []byte) []byte {
	payload = append(payload, r.server[:]...)
	for _, public := range r.clients {
		payload = append(payload, public[:]...)
	}
	payload = binary.BigEndian.AppendUint64(payload, r.serial)
	payload = binary.BigEndian.AppendUint32(payload, r.vni)
	payload = binary.BigEndian.AppendUint64(payload, uint64(r.bindLifetime))
	payload = binary.BigEndian.AppendUint64(payload, uint64(r.idleLifetime))
	for _, address := range r.addresses {
		payload = appendAddress(payload, address)
	}
	return payload
}

func parseRelayEndpoint(data []byte) (relayEndpoint, bool) {
	if len(data) < 124+18 || (len(data)-124)%18 != 0 {
		return relayEndpoint{}, false
	}
	r := relayEndpoint{
		server:       key.DiscoPublic(data),
		clients:      [2]key.DiscoPublic{key.DiscoPublic(data[32:]), key.DiscoPublic(data[64:])},
		serial:       binary.BigEndian.Uint64(data[96:]),
		vni:          binary.BigEndian.Uint32(data[104:]),
		bindLifetime: time.Duration(binary.BigEndian.Uint64(data[108:])),
		idleLifetime: time.Duration(binary.BigEndian.Uint64(data[116:])),
		addresses:    parseAddresses(data[124:]),
	}
	return r, r.vni != 0 && r.vni < 1<<24 && r.bindLifetime > 0 && len(r.addresses) > 0
}

func (r *relayEndpoint) remote(local key.DiscoPublic) key.DiscoPublic {
	switch local {
	case r.clients[0]:
		return r.clients[1]
	case r.clients[1]:
		return r.clients[0]
	default:
		return key.DiscoPublic{}
	}
}

func newGeneration() uint32 {
	var id [4]byte
	rand.Read(id[:])
	return max(1, binary.BigEndian.Uint32(id[:]))
}
