package tailscale

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/internal/engine"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tailscale/peer"
	"github.com/sagernet/sing-tailscale/policy"
	"github.com/sagernet/sing-tailscale/transport"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/gaissmai/bart"
)

type preferences struct {
	acceptRoutes bool
	exit         string
	advertised   []netip.Prefix
	local        []netip.Prefix
}

type configuration struct {
	view    networkView
	device  InterfaceConfig
	session engine.Config
}

func compile(network *control.NetworkMap, prefs preferences, previous *DNS) (*configuration, error) {
	view := networkView{
		Network:   network,
		peersByIP: make(map[netip.Addr]*control.Node),
		peersByID: make(map[string]*control.Node, len(network.Peers)),
		nodeKeys:  make(map[key.NodePublic]bool, len(network.Peers)+1),
		routes:    new(bart.Table[*control.Node]),
	}
	view.nodeKeys[network.Self.Key] = true
	for peer := range view.activePeers {
		for _, address := range peer.Addresses {
			view.peersByIP[address.Addr()] = peer
		}
		view.peersByID[peer.StableID] = peer
		view.nodeKeys[peer.Key] = true
	}
	if prefs.exit != "" {
		if peer := view.findExit(prefs.exit); peer != nil && peer.ExitNodeOption() {
			view.ExitNode = peer
		}
	}
	view.DNS = newDNS(network, view.ExitNode, previous)
	peers := view.peersByIP
	access, err := policy.New(network.PacketFilter, func(ip netip.Addr, capability string) bool {
		node := peers[ip]
		return node != nil && node.HasCap(capability)
	})
	if err != nil {
		return nil, E.Cause(err, "compile packet filter")
	}
	view.policy = access
	view.advertisesExit = slices.ContainsFunc(prefs.advertised, func(prefix netip.Prefix) bool { return prefix.Bits() == 0 })
	view.selectRoutes(prefs.acceptRoutes)
	if view.ExitNode != nil {
		view.excluded, err = view.exitExclusions(prefs.local)
		if err != nil {
			return nil, err
		}
	}
	session := engine.Config{
		Addresses:       network.Self.Addresses,
		AdvertiseRoutes: prefs.advertised,
		Policy:          access,
		Transport: transport.Config{
			DERPMap:             network.DERPMap,
			RelayClientDisabled: network.Self.HasCap("disable-relay-client"),
			RelayServerDisabled: network.Self.HasCap("disable-relay-server"),
			UPnPDisabled:        network.Self.HasCap("debug-disable-upnp"),
			Peers:               make([]peer.Config, 0, len(network.Peers)),
		},
	}
	for node := range view.activePeers {
		config, err := view.configurePeer(node)
		if err != nil {
			return nil, err
		}
		session.Transport.Peers = append(session.Transport.Peers, config)
	}
	return &configuration{view: view, device: view.interfaceConfig(), session: session}, nil
}

func (s *networkView) activePeers(yield func(*control.Node) bool) {
	for _, peer := range s.Network.Peers {
		if !peer.Expired && !yield(peer) {
			return
		}
	}
}

func (s *networkView) findExit(name string) *control.Node {
	if peer := s.peersByID[name]; peer != nil {
		return peer
	}
	if address, err := netip.ParseAddr(name); err == nil {
		return s.peersByIP[address.Unmap()]
	}
	name = strings.TrimSuffix(name, ".")
	var match *control.Node
	for peer := range s.activePeers {
		dnsName := strings.TrimSuffix(peer.Name, ".")
		label, _, _ := strings.Cut(dnsName, ".")
		if strings.EqualFold(dnsName, name) || strings.EqualFold(label, name) || strings.EqualFold(peer.Hostinfo.Hostname, name) {
			if match != nil {
				return nil
			}
			match = peer
		}
	}
	return match
}
