package control

import (
	"encoding/json"
	"net/netip"
	"time"

	"github.com/sagernet/sing-tailscale/derp"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tailscale/policy"
)

const CapabilityVersion = 152

type NetworkMap struct {
	Self         *Node
	Peers        map[int64]*Node
	UserProfiles map[int64]UserProfile
	Domain       string
	DERPMap      *derp.Map
	DNS          *DNSConfig
	PacketFilter []policy.Rule
	SSHPolicy    *SSHPolicy
}

type Node struct {
	ID                            int64
	StableID                      string
	Name                          string
	User                          int64
	Sharer                        int64
	Key                           key.NodePublic
	KeyExpiry                     time.Time
	KeySignature                  []byte
	DiscoKey                      key.DiscoPublic
	Addresses                     []netip.Prefix
	AllowedIPs                    []netip.Prefix
	Endpoints                     []netip.AddrPort
	HomeDERP                      int
	Hostinfo                      Hostinfo
	Cap                           int
	CapMap                        map[string][]json.RawMessage
	Tags                          []string
	PrimaryRoutes                 []netip.Prefix
	LastSeen                      *time.Time
	Online                        *bool
	MachineAuthorized             bool
	UnsignedPeerAPIOnly           bool
	Expired                       bool
	SelfNodeV4MasqAddrForThisPeer netip.Addr
	SelfNodeV6MasqAddrForThisPeer netip.Addr
	IsWireGuardOnly               bool
	IsJailed                      bool
	ExitNodeDNSResolvers          []Resolver
}

func (n *Node) HasCap(capability string) bool {
	_, loaded := n.CapMap[capability]
	return loaded
}

func (n *Node) SupportsHybridHandshake() bool {
	return n.Cap >= 152 && !n.HasCap("https://tailscale.com/cap/disable-hybrid-handshakes")
}

func (n *Node) SupportsDiscoKeyAdvertisement() bool {
	return n.Cap >= 144
}

type UserProfile struct {
	ID            int64
	LoginName     string
	DisplayName   string
	ProfilePicURL string
}

type Hostinfo struct {
	IPNVersion      string         `json:",omitempty"`
	OS              string         `json:",omitempty"`
	App             string         `json:",omitempty"`
	Hostname        string         `json:",omitempty"`
	GoArch          string         `json:",omitempty"`
	GoVersion       string         `json:",omitempty"`
	ShareeNode      bool           `json:",omitempty"`
	ShieldsUp       bool           `json:",omitempty"`
	NoLogsNoSupport bool           `json:",omitempty"`
	Userspace       bool           `json:",omitempty"`
	UserspaceRouter bool           `json:",omitempty"`
	RoutableIPs     []netip.Prefix `json:",omitempty"`
	RequestTags     []string       `json:",omitempty"`
	Services        []Service      `json:",omitempty"`
	NetInfo         *NetInfo       `json:",omitempty"`
	SSHHostKeys     []string       `json:"sshHostKeys,omitempty"`
	PeerRelay       bool           `json:",omitempty"`
	ExitNodeID      string         `json:",omitempty"`
}

type Service struct {
	Proto       string
	Port        uint16
	Description string `json:",omitempty"`
}

type NetInfo struct {
	UPnP                  bool `json:",omitempty"`
	HavePortMap           bool `json:",omitempty"`
	PMP                   bool `json:",omitempty"`
	PCP                   bool `json:",omitempty"`
	MappingVariesByDestIP bool
	WorkingIPv6           bool
	WorkingUDP            bool
	PreferredDERP         int                `json:",omitempty"`
	DERPLatency           map[string]float64 `json:",omitempty"`
}
