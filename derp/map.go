package derp

import (
	"context"
	"net/netip"
	"slices"

	E "github.com/sagernet/sing/common/exceptions"
)

type Map struct {
	Regions            map[int]*Region
	HomeParams         *HomeParams `json:",omitempty"`
	OmitDefaultRegions bool        `json:"omitDefaultRegions,omitempty"`
}

type HomeParams struct {
	RegionScore map[int]float64
}

type Region struct {
	RegionID        int
	RegionCode      string
	RegionName      string
	Avoid           bool
	NoMeasureNoHome bool
	Nodes           []*Node
}

type Node struct {
	Name     string
	RegionID int
	HostName string
	CertName string
	IPv4     string
	IPv6     string
	DERPPort int
	STUNPort int
	STUNOnly bool
}

func (r *Region) sameNodes(other *Region) bool {
	return r == other || other != nil && slices.EqualFunc(r.Nodes, other.Nodes, func(a, b *Node) bool {
		return *a == *b
	})
}

func (n *Node) Addresses(ctx context.Context, lookup func(context.Context, string) ([]netip.Addr, error)) ([]netip.Addr, error) {
	var addresses []netip.Addr
	if address, err := netip.ParseAddr(n.IPv4); err == nil && address.Is4() {
		addresses = append(addresses, address)
	}
	if address, err := netip.ParseAddr(n.IPv6); err == nil && address.Is6() {
		addresses = append(addresses, address)
	}
	if n.IPv4 == "" || n.IPv6 == "" {
		var resolved []netip.Addr
		if address, err := netip.ParseAddr(n.HostName); err == nil {
			resolved = []netip.Addr{address}
		} else {
			resolved, err = lookup(ctx, n.HostName)
			if err != nil && len(addresses) == 0 {
				return nil, err
			}
		}
		for _, address := range resolved {
			address = address.Unmap()
			if address.Is4() && n.IPv4 == "" || address.Is6() && n.IPv6 == "" {
				addresses = append(addresses, address)
			}
		}
	}
	if len(addresses) == 0 {
		return nil, E.New("no addresses for ", n.HostName)
	}
	return addresses, nil
}
