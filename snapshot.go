package tailscale

import (
	"encoding/json"
	"net/netip"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tailscale/policy"

	"github.com/gaissmai/bart"
	"go4.org/netipx"
)

const (
	StateNoState          = "NoState"
	StateStarting         = "Starting"
	StateNeedsLogin       = "NeedsLogin"
	StateNeedsMachineAuth = "NeedsMachineAuth"
	StateNeedsTailnetLock = "NeedsTailnetLock"
	StateRunning          = "Running"
	StateStopped          = "Stopped"
)

type Snapshot struct {
	State     string
	LockError error
	AuthURL   string
	Online    bool
	Changed   <-chan struct{}
	networkView
}

type networkView struct {
	Network  *control.NetworkMap
	ExitNode *control.Node
	DNS      *DNS

	peersByIP      map[netip.Addr]*control.Node
	peersByID      map[string]*control.Node
	nodeKeys       map[key.NodePublic]bool
	routes         *bart.Table[*control.Node]
	excluded       *netipx.IPSet
	policy         *policy.Policy
	advertisesExit bool
}

func (s *Snapshot) PeerByIP(ip netip.Addr) *control.Node {
	return s.peersByIP[ip.Unmap()]
}

func (s *Snapshot) PeerByID(id string) *control.Node {
	return s.peersByID[id]
}

func (s *Snapshot) HasNodeKey(publicKey key.NodePublic) bool {
	return s.nodeKeys[publicKey]
}

func (s *Snapshot) PeerCapabilities(ip netip.Addr) map[string][]json.RawMessage {
	if s.PeerByIP(ip) == nil {
		return nil
	}
	for _, addr := range s.Network.Self.Addresses {
		if addr.Addr().Is4() == ip.Is4() {
			return s.policy.Capabilities(ip, addr.Addr())
		}
	}
	return nil
}

func (s *Snapshot) CanUseExitNode(ip netip.Addr) bool {
	return s.advertisesExit && s.PeerByIP(ip) != nil && s.policy.CanUseExitNode(ip)
}

func (s *Snapshot) Route(ip netip.Addr) (*control.Node, netip.Prefix) {
	ip = ip.Unmap()
	prefix, peer, _ := s.routes.LookupPrefixLPM(netip.PrefixFrom(ip, ip.BitLen()))
	if peer == nil || prefix.Bits() == 0 && s.excluded.Contains(ip) {
		return nil, netip.Prefix{}
	}
	return peer, prefix
}

func emptyView() networkView {
	return networkView{DNS: new(DNS), routes: new(bart.Table[*control.Node])}
}
