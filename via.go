package tailscale

import (
	"encoding/binary"
	"net/netip"

	"github.com/sagernet/sing-tailscale/internal/tsaddr"
)

func MapVia(siteID uint32, address netip.Addr) netip.Addr {
	raw := tsaddr.Via.Addr().As16()
	binary.BigEndian.PutUint32(raw[8:], siteID)
	ip := address.As4()
	copy(raw[12:], ip[:])
	return netip.AddrFrom16(raw)
}

func UnmapVia(address netip.Addr) netip.Addr {
	if !tsaddr.Via.Contains(address) {
		return address
	}
	raw := address.As16()
	return netip.AddrFrom4([4]byte(raw[12:]))
}
