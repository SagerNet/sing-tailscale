package controlclient

import (
	"encoding/json"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/derp"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tailscale/policy"
)

type MapRequest struct {
	NodeKey       key.NodePublic
	DiscoKey      key.DiscoPublic
	Hostinfo      *control.Hostinfo
	Endpoints     []netip.AddrPort `json:",omitempty"`
	EndpointTypes []int            `json:",omitempty"`
}

type mapResponse struct {
	TKAInfo           *lockInfo
	KeepAlive         bool
	PingRequest       *pingRequest
	PopBrowserURL     string
	Node              *control.Node
	DERPMap           *derp.Map
	Peers             []*control.Node
	PeersChanged      []*control.Node
	PeersRemoved      []int64
	PeersChangedPatch []peerChange
	PeerSeenChange    map[int64]bool
	OnlineChange      map[int64]bool
	DNSConfig         *control.DNSConfig
	Domain            string
	PacketFilter      []policy.Rule
	PacketFilters     map[string][]policy.Rule
	UserProfiles      []control.UserProfile
	SSHPolicy         *control.SSHPolicy
}

type peerChange struct {
	NodeID       int64
	DERPRegion   int
	Cap          int
	CapMap       map[string][]json.RawMessage
	Endpoints    []netip.AddrPort
	Key          *key.NodePublic
	KeySignature []byte
	DiscoKey     *key.DiscoPublic
	Online       *bool
	LastSeen     *time.Time
	KeyExpiry    *time.Time
}

type mapStream struct {
	network control.NetworkMap
	filters map[string][]policy.Rule
}

func (s *mapStream) apply(update *mapResponse) *control.NetworkMap {
	next := s.network
	if update.Node != nil {
		next.Self = update.Node
		if next.Self.AllowedIPs == nil {
			next.Self.AllowedIPs = next.Self.Addresses
		}
	}
	if update.Domain != "" {
		next.Domain = update.Domain
	}
	if update.DNSConfig != nil {
		next.DNS = update.DNSConfig
	}
	if update.SSHPolicy != nil {
		next.SSHPolicy = update.SSHPolicy
	}
	if relay := update.DERPMap; relay != nil {
		if previous := next.DERPMap; previous != nil {
			if relay.Regions == nil {
				relay.Regions = previous.Regions
				relay.OmitDefaultRegions = previous.OmitDefaultRegions
			}
			if relay.HomeParams == nil || relay.HomeParams.RegionScore == nil {
				relay.HomeParams = previous.HomeParams
			}
		}
		next.DERPMap = relay
	}
	if len(update.UserProfiles) != 0 {
		next.UserProfiles = maps.Clone(next.UserProfiles)
		if next.UserProfiles == nil {
			next.UserProfiles = make(map[int64]control.UserProfile, len(update.UserProfiles))
		}
		for _, profile := range update.UserProfiles {
			next.UserProfiles[profile.ID] = profile
		}
	}
	if update.PacketFilter != nil || update.PacketFilters != nil {
		next.PacketFilter = s.applyFilters(update)
	}
	next.Peers = update.applyPeers(next.Peers)
	s.network = next
	return &next
}

func (s *mapStream) applyFilters(update *mapResponse) []policy.Rule {
	if s.filters == nil {
		s.filters = make(map[string][]policy.Rule)
	}
	if update.PacketFilter != nil {
		s.filters["base"] = update.PacketFilter
	}
	if rules, found := update.PacketFilters["*"]; found && rules == nil {
		clear(s.filters)
	}
	for name, rules := range update.PacketFilters {
		if rules == nil {
			delete(s.filters, name)
		} else {
			s.filters[name] = rules
		}
	}
	var combined []policy.Rule
	for _, name := range slices.Sorted(maps.Keys(s.filters)) {
		combined = append(combined, s.filters[name]...)
	}
	return combined
}

func (update *mapResponse) applyPeers(previous map[int64]*control.Node) map[int64]*control.Node {
	changes := update.PeersChanged
	var peers map[int64]*control.Node
	switch {
	case len(update.Peers) != 0:
		changes = update.Peers
	case previous != nil:
		if len(changes) == 0 && len(update.PeersRemoved) == 0 && len(update.PeersChangedPatch) == 0 &&
			len(update.PeerSeenChange) == 0 && len(update.OnlineChange) == 0 {
			return previous
		}
		peers = maps.Clone(previous)
		for _, id := range update.PeersRemoved {
			delete(peers, id)
		}
	}
	if peers == nil {
		peers = make(map[int64]*control.Node, len(changes))
	}
	for _, peer := range changes {
		if peer.AllowedIPs == nil {
			peer.AllowedIPs = peer.Addresses
		}
		peers[peer.ID] = peer
	}
	edit := func(id int64) *control.Node {
		peer := peers[id]
		if peer != nil && peer == previous[id] {
			clone := *peer
			peer = &clone
			peers[id] = peer
		}
		return peer
	}
	for id, seen := range update.PeerSeenChange {
		if peer := edit(id); peer != nil {
			if seen {
				peer.LastSeen = new(time.Now())
			} else {
				peer.LastSeen = nil
			}
		}
	}
	for id, online := range update.OnlineChange {
		if peer := edit(id); peer != nil {
			peer.Online = &online
		}
	}
	for _, change := range update.PeersChangedPatch {
		if peer := edit(change.NodeID); peer != nil {
			change.apply(peer)
		}
	}
	return peers
}

func (change *peerChange) apply(peer *control.Node) {
	if change.DERPRegion != 0 {
		peer.HomeDERP = change.DERPRegion
	}
	if change.Cap != 0 {
		peer.Cap = change.Cap
	}
	if change.CapMap != nil {
		peer.CapMap = change.CapMap
	}
	if change.Endpoints != nil {
		peer.Endpoints = change.Endpoints
	}
	if change.Key != nil {
		peer.Key = *change.Key
	}
	if change.KeySignature != nil {
		peer.KeySignature = change.KeySignature
	}
	if change.DiscoKey != nil {
		peer.DiscoKey = *change.DiscoKey
	}
	if change.Online != nil {
		peer.Online = change.Online
	}
	if change.LastSeen != nil {
		peer.LastSeen = change.LastSeen
	}
	if change.KeyExpiry != nil {
		peer.KeyExpiry = *change.KeyExpiry
	}
}
