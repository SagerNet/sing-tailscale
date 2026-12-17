package portmap

import (
	"context"
	"encoding/binary"
	"net/netip"
	"time"
)

func (c *client) renewPCP(ctx context.Context, previous netip.AddrPort) (Mapping, time.Duration) {
	request := c.request(Mapping{Address: previous, Protocol: PCP}, requestedLifetime)
	response := c.exchange(ctx, request)
	if len(response) == 0 {
		return Mapping{}, 0
	}
	if response[0] == 0 {
		return c.renewPMP(ctx, previous)
	}
	if len(response) < 60 || response[3] != 0 || [12]byte(response[24:]) != c.nonce || response[36] != 17 || binary.BigEndian.Uint16(response[40:]) != c.local.Port() {
		return Mapping{}, 0
	}
	lifetime := binary.BigEndian.Uint32(response[4:])
	port := binary.BigEndian.Uint16(response[42:])
	address := netip.AddrFrom16([16]byte(response[44:])).Unmap()
	if lifetime == 0 || port == 0 || !address.IsGlobalUnicast() {
		return Mapping{}, 0
	}
	return Mapping{Address: netip.AddrPortFrom(address, port), Protocol: PCP}, time.Duration(lifetime) * time.Second
}

func (c *client) renewPMP(ctx context.Context, previous netip.AddrPort) (Mapping, time.Duration) {
	external := c.exchange(ctx, []byte{0, 0})
	if len(external) < 12 || binary.BigEndian.Uint16(external[2:]) != 0 {
		return Mapping{}, 0
	}
	address := netip.AddrFrom4([4]byte(external[8:]))
	if !address.IsGlobalUnicast() {
		return Mapping{}, 0
	}
	response := c.exchange(ctx, c.request(Mapping{Address: previous, Protocol: PMP}, requestedLifetime))
	if len(response) < 16 || binary.BigEndian.Uint16(response[2:]) != 0 || binary.BigEndian.Uint16(response[8:]) != c.local.Port() {
		return Mapping{}, 0
	}
	port := binary.BigEndian.Uint16(response[10:])
	lifetime := binary.BigEndian.Uint32(response[12:])
	if lifetime == 0 || port == 0 {
		return Mapping{}, 0
	}
	return Mapping{Address: netip.AddrPortFrom(address, port), Protocol: PMP}, time.Duration(lifetime) * time.Second
}

func (c *client) request(mapping Mapping, lifetime uint32) []byte {
	external := mapping.Address
	if !external.IsValid() {
		external = netip.AddrPortFrom(netip.IPv4Unspecified(), c.local.Port())
	}
	if mapping.Protocol == PMP {
		request := make([]byte, 12)
		request[1] = 1
		binary.BigEndian.PutUint16(request[4:], c.local.Port())
		if lifetime > 0 {
			binary.BigEndian.PutUint16(request[6:], external.Port())
		}
		binary.BigEndian.PutUint32(request[8:], lifetime)
		return request
	}
	request := make([]byte, 60)
	request[0], request[1] = 2, 1
	binary.BigEndian.PutUint32(request[4:], lifetime)
	client := c.local.Addr().As16()
	copy(request[8:], client[:])
	copy(request[24:], c.nonce[:])
	request[36] = 17
	binary.BigEndian.PutUint16(request[40:], c.local.Port())
	binary.BigEndian.PutUint16(request[42:], external.Port())
	ip := external.Addr().As16()
	copy(request[44:], ip[:])
	return request
}

func (c *client) exchange(ctx context.Context, request []byte) []byte {
retry:
	for timeout := 250 * time.Millisecond; timeout <= time.Second; timeout *= 2 {
		if _, err := c.socket.WriteToUDPAddrPort(request, c.gateway); err != nil {
			return nil
		}
		timer := time.After(timeout)
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-timer:
				continue retry
			case response := <-c.responses:
				if response[0] == request[0] && response[1] == request[1]|0x80 {
					return response
				}
				if request[0] == 2 && response[0] == 0 && binary.BigEndian.Uint16(response[2:]) == 1 {
					return response
				}
			}
		}
	}
	return nil
}
