package tailscale

import (
	"net/netip"
	"slices"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/internal/tsaddr"
	"github.com/sagernet/sing-tailscale/peer"

	"go4.org/netipx"
)

type InterfaceConfig struct {
	Suspended bool
	Addresses []netip.Prefix
	Routes    []netip.Prefix
}

func (s *networkView) selectRoutes(acceptRoutes bool) {
	for peer := range s.activePeers {
		for _, prefix := range peer.AllowedIPs {
			if prefix.Bits() == 0 {
				if peer == s.ExitNode {
					s.routes.Insert(prefix, peer)
				}
				continue
			}
			if !acceptRoutes && !slices.Contains(peer.Addresses, prefix) {
				continue
			}
			if previous, exists := s.routes.Get(prefix); exists && !preferRoute(prefix, peer, previous) {
				continue
			}
			s.routes.Insert(prefix, peer)
		}
	}
	for _, prefix := range s.Network.Self.Addresses {
		s.routes.Insert(prefix, s.Network.Self)
	}
}

func preferRoute(prefix netip.Prefix, peer, previous *control.Node) bool {
	direct := slices.Contains(peer.Addresses, prefix)
	if direct != slices.Contains(previous.Addresses, prefix) {
		return direct
	}
	primary := slices.Contains(peer.PrimaryRoutes, prefix)
	if primary != slices.Contains(previous.PrimaryRoutes, prefix) {
		return primary
	}
	return peer.ID < previous.ID
}

func (s *networkView) exitExclusions(local []netip.Prefix) (*netipx.IPSet, error) {
	var excluded netipx.IPSetBuilder
	excluded.AddPrefix(tsaddr.IPv4)
	excluded.AddPrefix(tsaddr.IPv6)
	for _, prefix := range local {
		excluded.AddPrefix(prefix)
	}
	for prefix := range s.routes.All() {
		if prefix.Bits() > 0 {
			excluded.AddPrefix(prefix)
		}
	}
	return excluded.IPSet()
}

func (s *networkView) interfaceConfig() InterfaceConfig {
	config := InterfaceConfig{Addresses: s.Network.Self.Addresses}
	for prefix, peer := range s.routes.AllSorted() {
		if prefix.Bits() > 0 && peer != s.Network.Self {
			config.Routes = append(config.Routes, prefix)
		}
	}
	return config
}

func (s *networkView) configurePeer(node *control.Node) (peer.Config, error) {
	config := peer.Config{
		Key:                 node.Key,
		Addresses:           node.Addresses,
		Hybrid:              node.SupportsHybridHandshake(),
		Masquerade4:         node.SelfNodeV4MasqAddrForThisPeer,
		Masquerade6:         node.SelfNodeV6MasqAddrForThisPeer,
		AdvertiseDiscoKey:   node.SupportsDiscoKeyAdvertisement(),
		IsJailed:            node.IsJailed,
		UnsignedPeerAPIOnly: node.UnsignedPeerAPIOnly,
		DiscoKey:            node.DiscoKey,
		HomeDERP:            node.HomeDERP,
		Endpoints:           node.Endpoints,
		WireGuardOnly:       node.IsWireGuardOnly,
	}
	var err error
	config.AllowedIPs, err = s.allowedIPs(node)
	if err != nil {
		return peer.Config{}, err
	}
	for _, addr := range node.Addresses {
		for _, self := range s.Network.Self.Addresses {
			if self.Addr().BitLen() != addr.Addr().BitLen() {
				continue
			}
			config.Relay = config.Relay || s.policy.HasCap(addr.Addr(), self.Addr(), "tailscale.com/cap/relay")
			config.RelayTarget = config.RelayTarget || node.Hostinfo.PeerRelay && s.policy.HasCap(addr.Addr(), self.Addr(), "tailscale.com/cap/relay-target")
		}
	}
	return config, nil
}

func (s *networkView) allowedIPs(node *control.Node) ([]netip.Prefix, error) {
	var allowed []netip.Prefix
	for _, prefix := range node.AllowedIPs {
		if owner, _ := s.routes.Get(prefix); owner != node {
			continue
		}
		if prefix.Bits() > 0 {
			allowed = append(allowed, prefix)
			continue
		}
		var viaExit netipx.IPSetBuilder
		viaExit.AddPrefix(prefix)
		viaExit.RemoveSet(s.excluded)
		exitRoutes, err := viaExit.IPSet()
		if err != nil {
			return nil, err
		}
		allowed = append(allowed, exitRoutes.Prefixes()...)
	}

	return allowed, nil
}
