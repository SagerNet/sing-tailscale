package policy

import (
	"encoding/json"
	"iter"
	"net/netip"
	"slices"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"

	"go4.org/netipx"
)

type Rule struct {
	SrcIPs   []string
	DstPorts []NetPortRange `json:",omitempty"`
	IPProto  []int          `json:",omitempty"`
	CapGrant []CapGrant     `json:",omitempty"`
}

type NetPortRange struct {
	IP    string
	Ports PortRange
}

type PortRange struct {
	First uint16
	Last  uint16
}

type CapGrant struct {
	Dsts   []netip.Prefix
	Caps   []string                     `json:",omitempty"`
	CapMap map[string][]json.RawMessage `json:",omitempty"`
}

type Policy struct {
	rules      []rule
	nodeHasCap func(netip.Addr, string) bool
}

type rule struct {
	sources      *netipx.IPSet
	sourceCaps   []string
	protocols    []int
	destinations []destination
	grants       []CapGrant
}

type destination struct {
	addresses netipx.IPRange
	ports     PortRange
}

func New(rules []Rule, nodeHasCap func(netip.Addr, string) bool) (*Policy, error) {
	p := &Policy{nodeHasCap: nodeHasCap}
	for i, raw := range rules {
		r := rule{
			protocols: raw.IPProto,
			grants:    raw.CapGrant,
		}
		if len(r.protocols) == 0 {
			r.protocols = []int{1, 6, 17, 58}
		}
		var sources netipx.IPSetBuilder
		for _, source := range raw.SrcIPs {
			if name, isCap := strings.CutPrefix(source, "cap:"); isCap {
				r.sourceCaps = append(r.sourceCaps, name)
				continue
			}
			if source == "*" {
				sources.AddPrefix(netip.PrefixFrom(netip.IPv4Unspecified(), 0))
				sources.AddPrefix(netip.PrefixFrom(netip.IPv6Unspecified(), 0))
				continue
			}
			addresses, err := parseRange(source)
			if err != nil {
				return nil, E.Cause(err, "rule ", i, " source")
			}
			sources.AddRange(addresses)
		}
		var err error
		r.sources, err = sources.IPSet()
		if err != nil {
			return nil, E.Cause(err, "rule ", i, " sources")
		}
		for _, dst := range raw.DstPorts {
			d := destination{ports: dst.Ports}
			if dst.IP != "*" {
				d.addresses, err = parseRange(dst.IP)
				if err != nil {
					return nil, E.Cause(err, "rule ", i, " destination")
				}
			}
			r.destinations = append(r.destinations, d)
		}
		p.rules = append(p.rules, r)
	}
	return p, nil
}

func parseRange(value string) (netipx.IPRange, error) {
	switch {
	case strings.Contains(value, "-"):
		return netipx.ParseIPRange(value)
	case strings.Contains(value, "/"):
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return netipx.IPRange{}, err
		}
		return netipx.RangeOfPrefix(prefix), nil
	default:
		ip, err := netip.ParseAddr(value)
		if err != nil {
			return netipx.IPRange{}, err
		}
		return netipx.IPRangeFrom(ip, ip), nil
	}
}

func (p *Policy) matchSource(r *rule, source netip.Addr) bool {
	return r.sources.Contains(source) || p.nodeHasCap != nil && slices.ContainsFunc(r.sourceCaps, func(name string) bool {
		return p.nodeHasCap(source, name)
	})
}

func (p *Policy) Allow(protocol uint8, source, target netip.AddrPort) bool {
	for i := range p.rules {
		r := &p.rules[i]
		if len(r.destinations) == 0 || !slices.Contains(r.protocols, int(protocol)) || !p.matchSource(r, source.Addr()) {
			continue
		}
		for _, dst := range r.destinations {
			if !dst.addresses.IsZero() && !dst.addresses.Contains(target.Addr()) {
				continue
			}
			if protocol == 1 || protocol == 58 || target.Port() >= dst.ports.First && target.Port() <= dst.ports.Last {
				return true
			}
		}
	}
	return false
}

func (p *Policy) grants(source, target netip.Addr) iter.Seq2[string, []json.RawMessage] {
	return func(yield func(string, []json.RawMessage) bool) {
		for i := range p.rules {
			r := &p.rules[i]
			if len(r.grants) == 0 || !p.matchSource(r, source) {
				continue
			}
			for _, grant := range r.grants {
				if !slices.ContainsFunc(grant.Dsts, func(prefix netip.Prefix) bool {
					return prefix.Contains(target)
				}) {
					continue
				}
				for _, name := range grant.Caps {
					if !yield(name, nil) {
						return
					}
				}
				for name, values := range grant.CapMap {
					if !yield(name, values) {
						return
					}
				}
			}
		}
	}
}

func (p *Policy) HasCap(source, target netip.Addr, capability string) bool {
	for name := range p.grants(source, target) {
		if name == capability {
			return true
		}
	}
	return false
}

func (p *Policy) Capabilities(source, target netip.Addr) map[string][]json.RawMessage {
	result := make(map[string][]json.RawMessage)
	for name, values := range p.grants(source, target) {
		result[name] = append(result[name], values...)
	}
	return result
}
