package tsaddr

import "net/netip"

var (
	IPv4 = netip.MustParsePrefix("100.64.0.0/10")
	IPv6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
	Via  = netip.MustParsePrefix("fd7a:115c:a1e0:b1a::/64")
)
