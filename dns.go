package tailscale

import (
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing/common"

	"github.com/miekg/dns"
)

type DNS struct {
	Suffix           string
	SearchDomains    []string
	DefaultResolvers []control.Resolver
	Routes           map[string][]control.Resolver
	magic            bool
	hosts            map[string]DNSResult
	subdomains       map[string]bool
	exitNodeFilters  []string
}

type DNSResult struct {
	Addresses []netip.Addr
	PTR       string
	Resolvers []control.Resolver
}

func newDNS(network *control.NetworkMap, exitNode *control.Node, previous *DNS) *DNS {
	_, suffix, _ := strings.Cut(strings.TrimSuffix(network.Self.Name, "."), ".")
	config := common.PtrValueOrDefault(network.DNS)
	d := &DNS{
		Suffix:           suffix,
		SearchDomains:    common.Map(config.Domains, dns.CanonicalName),
		DefaultResolvers: config.Resolvers,
		Routes:           make(map[string][]control.Resolver, len(config.Routes)),
		magic:            config.Proxied,
		hosts:            make(map[string]DNSResult),
		subdomains:       make(map[string]bool),
		exitNodeFilters:  config.ExitNodeFilteredSet,
	}
	if len(d.DefaultResolvers) == 0 {
		d.DefaultResolvers = config.FallbackResolvers
	}
	var exitResolvers []control.Resolver
	if exitNode != nil {
		if exitNode.IsWireGuardOnly {
			exitResolvers = exitNode.ExitNodeDNSResolvers
		} else if exitNode.SupportsDNSProxy() {
			if address := exitNode.PeerAPI(network.Self); address.IsValid() {
				exitResolvers = []control.Resolver{{Addr: "http://" + address.String() + "/dns-query"}}
			}
		}
	}
	useWithExit := func(resolver control.Resolver) bool { return resolver.UseWithExitNode }
	if len(exitResolvers) != 0 {
		d.DefaultResolvers = common.Filter(d.DefaultResolvers, useWithExit)
		if len(d.DefaultResolvers) == 0 {
			d.DefaultResolvers = exitResolvers
		}
	}
	for domain, resolvers := range config.Routes {
		if len(exitResolvers) != 0 && len(resolvers) != 0 {
			resolvers = common.Filter(resolvers, useWithExit)
			if len(resolvers) == 0 {
				continue
			}
		}
		d.Routes[dns.CanonicalName(domain)] = resolvers
	}
	if config.Proxied {
		if suffix != "" {
			d.Routes[dns.CanonicalName(suffix)] = nil
		}
		allowAAAA := network.Self.HasCap("magicdns-aaaa") || !slices.ContainsFunc(network.Self.Addresses, hasIPv4)
		d.addNode(network.Self, allowAAAA)
		for _, peer := range network.Peers {
			d.addNode(peer, allowAAAA)
		}
	}
	for _, record := range config.ExtraRecords {
		address, err := netip.ParseAddr(record.Value)
		if err != nil {
			continue
		}
		if record.Type != "" && !(record.Type == "A" && address.Is4() || record.Type == "AAAA" && address.Is6()) {
			continue
		}
		name := dns.CanonicalName(record.Name)
		host := d.hosts[name]
		host.Addresses = append(host.Addresses, address)
		d.hosts[name] = host
	}
	if d.equal(previous) {
		return previous
	}
	return d
}

func (d *DNS) equal(other *DNS) bool {
	return d.magic == other.magic && d.Suffix == other.Suffix &&
		slices.Equal(d.SearchDomains, other.SearchDomains) &&
		slices.Equal(d.exitNodeFilters, other.exitNodeFilters) &&
		equalResolvers(d.DefaultResolvers, other.DefaultResolvers) &&
		maps.EqualFunc(d.Routes, other.Routes, equalResolvers) &&
		maps.Equal(d.subdomains, other.subdomains) &&
		maps.EqualFunc(d.hosts, other.hosts, func(a, b DNSResult) bool {
			return a.PTR == b.PTR && slices.Equal(a.Addresses, b.Addresses)
		})
}

func equalResolvers(a, b []control.Resolver) bool {
	return slices.EqualFunc(a, b, func(left, right control.Resolver) bool {
		return left.Addr == right.Addr && left.UseWithExitNode == right.UseWithExitNode &&
			slices.Equal(left.BootstrapResolution, right.BootstrapResolution)
	})
}

func hasIPv4(prefix netip.Prefix) bool {
	return prefix.Addr().Is4()
}

func (d *DNS) addNode(node *control.Node, allowAAAA bool) {
	if node.Name == "" {
		return
	}
	name := dns.CanonicalName(node.Name)
	if node.HasCap("dns-subdomain-resolve") {
		d.subdomains[name] = true
	}
	allowAAAA = allowAAAA || !slices.ContainsFunc(node.Addresses, hasIPv4)
	var host DNSResult
	for _, prefix := range node.Addresses {
		address := prefix.Addr()
		if address.Is4() || allowAAAA {
			host.Addresses = append(host.Addresses, address)
		}
		reverse, _ := dns.ReverseAddr(address.String())
		d.hosts[reverse] = DNSResult{PTR: name}
	}
	d.hosts[name] = host
}

func (d *DNS) Lookup(name string) (DNSResult, bool) {
	name = dns.CanonicalName(name)
	if d.magic {
		if address, ok := d.viaAddress(name); ok {
			return DNSResult{Addresses: []netip.Addr{address}}, true
		}
	}
	if host, loaded := d.hosts[name]; loaded {
		return host, true
	}
	var forward []control.Resolver
	var local bool
	for suffix := name; ; {
		if d.subdomains[suffix] {
			return d.hosts[suffix], true
		}
		if resolvers, loaded := d.Routes[suffix]; loaded {
			if len(resolvers) == 0 {
				local = true
			} else if forward == nil {
				forward = resolvers
			}
		}
		if suffix == "." {
			break
		}
		offset, last := dns.NextLabel(suffix, 0)
		if last {
			suffix = "."
		} else {
			suffix = suffix[offset:]
		}
	}
	if local {
		return DNSResult{}, true
	}
	return DNSResult{Resolvers: forward}, forward != nil
}

func (d *DNS) SearchNames(name string, search bool) []string {
	if !search || dns.CountLabel(name) != 1 {
		return nil
	}
	label := dns.Fqdn(name)
	return common.Map(d.SearchDomains, func(suffix string) string {
		return label + suffix
	})
}

func (d *DNS) Preferred(name string, search bool) bool {
	if _, matched := d.Lookup(name); matched {
		return true
	}
	for _, candidate := range d.SearchNames(name, search) {
		result, _ := d.Lookup(candidate)
		if len(result.Addresses) != 0 || len(result.Resolvers) != 0 {
			return true
		}
	}
	return false
}

func (d *DNS) AllowExitQuery(name string) bool {
	name = strings.TrimSuffix(dns.CanonicalName(name), ".")
	for _, filter := range d.exitNodeFilters {
		if filter == name || strings.HasPrefix(filter, ".") && strings.HasSuffix(name, filter) {
			return false
		}
	}
	return true
}

func (d *DNS) viaAddress(name string) (netip.Addr, bool) {
	label, parent, _ := strings.Cut(name, ".")
	ip, site, ok := strings.Cut(label, "-via-")
	if !ok || parent != "" && !dns.IsSubDomain("ts.net.", parent) && !dns.IsSubDomain("tailscale.net.", parent) && parent != dns.CanonicalName(d.Suffix) {
		return netip.Addr{}, false
	}
	address, err := netip.ParseAddr(strings.ReplaceAll(ip, "-", "."))
	if err != nil || !address.Is4() {
		return netip.Addr{}, false
	}
	id, err := strconv.ParseUint(site, 0, 32)
	if err != nil {
		return netip.Addr{}, false
	}
	return MapVia(uint32(id), address), true
}
