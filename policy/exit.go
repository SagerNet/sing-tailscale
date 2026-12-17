package policy

import (
	"net/netip"

	"github.com/sagernet/sing-tailscale/internal/tsaddr"
	"github.com/sagernet/sing/common"

	"go4.org/netipx"
)

var (
	publicIPv6 = netip.MustParsePrefix("2000::/3")
	publicIPv4 = func() []netipx.IPRange {
		var addresses netipx.IPSetBuilder
		addresses.AddPrefix(netip.PrefixFrom(netip.IPv4Unspecified(), 0))
		addresses.RemovePrefix(tsaddr.IPv4)
		for _, excluded := range []string{
			"0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8",
			"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3",
		} {
			addresses.RemovePrefix(netip.MustParsePrefix(excluded))
		}
		return common.Must1(addresses.IPSet()).Ranges()
	}()
)

func (p *Policy) CanUseExitNode(source netip.Addr) bool {
	var destinations netipx.IPSetBuilder
	for i := range p.rules {
		r := &p.rules[i]
		if len(r.destinations) == 0 || !p.matchSource(r, source) {
			continue
		}
		for _, dst := range r.destinations {
			if dst.addresses.IsZero() {
				return true
			}
			destinations.AddRange(dst.addresses)
		}
	}
	set := common.Must1(destinations.IPSet())
	return set.ContainsPrefix(publicIPv6) || common.All(publicIPv4, set.ContainsRange)
}
