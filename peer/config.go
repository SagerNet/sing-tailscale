package peer

import (
	"net/netip"

	"github.com/sagernet/sing-tailscale/key"
)

type Config struct {
	Key                 key.NodePublic
	Addresses           []netip.Prefix
	AllowedIPs          []netip.Prefix
	Masquerade4         netip.Addr
	Masquerade6         netip.Addr
	PresharedKey        [32]byte
	Hybrid              bool
	IsJailed            bool
	UnsignedPeerAPIOnly bool
	AdvertiseDiscoKey   bool

	DiscoKey      key.DiscoPublic
	HomeDERP      int
	Endpoints     []netip.AddrPort
	WireGuardOnly bool
	Relay         bool
	RelayTarget   bool
}
