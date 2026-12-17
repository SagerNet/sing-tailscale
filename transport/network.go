package transport

import (
	"cmp"
	"context"
	"math"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/derp"
	"github.com/sagernet/sing-tailscale/internal/portmap"
	"github.com/sagernet/sing-tailscale/internal/tsaddr"
	"github.com/sagernet/sing/common"
	C "github.com/sagernet/sing/common/control"
)

type NetworkInfo struct {
	control.NetInfo
	Endpoints     []netip.AddrPort
	EndpointTypes []int
	LocalPrefixes []netip.Prefix
}

type networkSample struct {
	local   []netip.Addr
	servers [2]netip.AddrPort
}

const (
	endpointLocal         = 1
	endpointSTUN          = 2
	endpointMapped        = 3
	endpointSTUNLocalPort = 4
)

func (i *NetworkInfo) add(address netip.AddrPort, kind int) {
	if !address.IsValid() || address.Port() == 0 || slices.Contains(i.Endpoints, address) {
		return
	}
	i.Endpoints = append(i.Endpoints, address)
	i.EndpointTypes = append(i.EndpointTypes, kind)
}

func (i *NetworkInfo) changed(previous *NetworkInfo) bool {
	return i.PreferredDERP != previous.PreferredDERP ||
		i.WorkingUDP != previous.WorkingUDP ||
		i.WorkingIPv6 != previous.WorkingIPv6 ||
		i.MappingVariesByDestIP != previous.MappingVariesByDestIP ||
		i.PCP != previous.PCP || i.PMP != previous.PMP || i.UPnP != previous.UPnP ||
		!slices.Equal(i.Endpoints, previous.Endpoints) ||
		!slices.Equal(i.EndpointTypes, previous.EndpointTypes) ||
		!slices.Equal(i.LocalPrefixes, previous.LocalPrefixes)
}

type localNetwork struct {
	addresses []netip.Addr
	prefixes  []netip.Prefix
	endpoints []netip.AddrPort
}

func readLocalNetwork(finder C.InterfaceFinder, sockets sockets) localNetwork {
	var local localNetwork
	for _, iface := range finder.Interfaces() {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		for _, prefix := range iface.Addresses {
			ip := prefix.Addr().Unmap()
			if !ip.IsGlobalUnicast() || tsaddr.IPv4.Contains(ip) || tsaddr.IPv6.Contains(ip) {
				continue
			}
			if prefix.Addr().Is4In6() {
				prefix = netip.PrefixFrom(ip, prefix.Bits()-96)
			}
			local.addresses = append(local.addresses, ip)
			local.prefixes = append(local.prefixes, prefix.Masked())
		}
	}
	slices.SortFunc(local.addresses, netip.Addr.Compare)
	slices.SortFunc(local.prefixes, netip.Prefix.Compare)
	local.addresses = slices.Compact(local.addresses)
	local.prefixes = slices.Compact(local.prefixes)
	local.endpoints = sockets.endpoints(local.addresses)
	return local
}

type networkSurvey struct {
	env      Environment
	derp     *derp.Client
	stun     stunClient
	onChange func(NetworkInfo)
	onSurvey func(networkSample)
	local    atomic.Pointer[NetworkInfo]
	refresh  chan struct{}
	access   sync.Mutex
	regions  *derp.Map
	active   *binding
	gateway  portmap.Config
	measured NetworkInfo
	mapping  portmap.Mapping
}

func newNetworkSurvey(env Environment, client *derp.Client, onChange func(NetworkInfo)) *networkSurvey {
	n := &networkSurvey{
		env:      env,
		derp:     client,
		onChange: onChange,
		refresh:  make(chan struct{}, 1),
		gateway:  portmap.Config{DisableUPnP: true},
	}
	n.local.Store(&NetworkInfo{})
	return n
}

func (n *networkSurvey) update(regions *derp.Map, disableUPnP bool) {
	n.access.Lock()
	defer n.access.Unlock()
	if n.regions == regions && n.gateway.DisableUPnP == disableUPnP {
		return
	}
	if n.gateway.DisableUPnP != disableUPnP {
		n.gateway.DisableUPnP = disableUPnP
		n.mapping = portmap.Mapping{}
	}
	n.regions = regions
	n.measured.PreferredDERP = selectHome(regions, n.measured.PreferredDERP, nil)
	n.derp.Update(regions, n.measured.PreferredDERP)
	n.snapshot()
	n.schedule()
}

func (n *networkSurvey) rebind(active *binding) {
	gateway := n.env.mappingConfig(active.sockets)
	n.access.Lock()
	gateway.DisableUPnP = n.gateway.DisableUPnP
	if gateway != n.gateway {
		n.mapping = portmap.Mapping{}
		n.gateway = gateway
	}
	rebound := n.active != nil
	n.active = active
	n.measured.Endpoints = nil
	n.measured.EndpointTypes = nil
	n.snapshot()
	n.access.Unlock()
	if rebound {
		n.derp.CheckConnections()
	}
	n.schedule()
}

func (n *networkSurvey) schedule() {
	select {
	case n.refresh <- struct{}{}:
	default:
	}
}

func (n *networkSurvey) run(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	var fullSurvey time.Time
	var mapper portMapper
	defer func() {
		mapper.close()
		n.access.Lock()
		n.active = nil
		n.mapping = portmap.Mapping{}
		n.access.Unlock()
	}()
	var reported NetworkInfo
	notify := func() {
		info := n.local.Load()
		if n.onChange != nil && info.changed(&reported) {
			reported = *info
			n.onChange(*info)
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case mapping := <-mapper.updates:
			n.access.Lock()
			if mapper.config == n.gateway {
				n.mapping = mapping
				n.snapshot()
			}
			n.access.Unlock()
			notify()
			continue
		case <-n.refresh:
			fullSurvey = time.Time{}
		case <-ticker.C:
		}
		n.access.Lock()
		active, regions, gateway := n.active, n.regions, n.gateway
		n.access.Unlock()
		if active == nil || active.ctx.Err() != nil {
			continue
		}
		mapper.update(ctx, n.env, gateway)
		notify()
		measureAll := time.Since(fullSurvey) >= 10*time.Minute
		report, servers := n.survey(active, regions, n.local.Load(), measureAll)
		n.access.Lock()
		if active.ctx.Err() != nil || regions != n.regions {
			n.access.Unlock()
			continue
		}
		n.measured = report
		n.derp.Update(regions, report.PreferredDERP)
		n.snapshot()
		n.access.Unlock()
		if measureAll && (report.WorkingUDP || report.PreferredDERP != 0) {
			fullSurvey = time.Now()
		}
		if n.onSurvey != nil {
			n.onSurvey(networkSample{local: active.local.addresses, servers: servers})
		}
		notify()
	}
}

func (n *networkSurvey) snapshot() {
	if n.active == nil {
		return
	}
	info := NetworkInfo{NetInfo: n.measured.NetInfo, LocalPrefixes: n.active.local.prefixes}
	if mapping := n.mapping; mapping.Address.IsValid() {
		info.HavePortMap = true
		info.PCP = mapping.Protocol == portmap.PCP
		info.PMP = mapping.Protocol == portmap.PMP
		info.UPnP = mapping.Protocol == portmap.UPnP
		info.add(mapping.Address, endpointMapped)
	}
	for i, address := range n.measured.Endpoints {
		info.add(address, n.measured.EndpointTypes[i])
	}
	for _, address := range n.active.local.endpoints {
		info.add(address, endpointLocal)
	}
	n.local.Store(&info)
}

type measurement struct {
	region  int
	latency time.Duration
	server  netip.AddrPort
	mapped  netip.AddrPort
}

func (n *networkSurvey) survey(active *binding, regions *derp.Map, previous *NetworkInfo, measureAll bool) (NetworkInfo, [2]netip.AddrPort) {
	info := NetworkInfo{NetInfo: control.NetInfo{DERPLatency: make(map[string]float64)}}
	candidates := regionsToMeasure(regions, previous, measureAll)
	results := n.measureSTUN(active, candidates)
	scores := make(map[int]float64)
	var inet4, inet6 measurement
	for _, result := range results {
		if scores[result.region] == 0 || result.latency.Seconds() < scores[result.region] {
			scores[result.region] = result.latency.Seconds()
		}
		name := strconv.Itoa(result.region)
		if result.mapped.Addr().Is4() {
			name += "-v4"
			if inet4.mapped.IsValid() && inet4.server.Addr() != result.server.Addr() && inet4.mapped != result.mapped {
				info.MappingVariesByDestIP = true
			}
			if !inet4.mapped.IsValid() || result.latency < inet4.latency {
				inet4 = result
			}
		} else {
			name += "-v6"
			if !inet6.mapped.IsValid() || result.latency < inet6.latency {
				inet6 = result
			}
		}
		if current, loaded := info.DERPLatency[name]; !loaded || result.latency.Seconds() < current {
			info.DERPLatency[name] = result.latency.Seconds()
		}
	}
	info.WorkingUDP = len(results) != 0
	info.WorkingIPv6 = inet6.mapped.IsValid()
	if !info.WorkingUDP && len(candidates) > 1 {
		scores = n.measureHTTPS(active.ctx, candidates)
	}
	info.PreferredDERP = previous.PreferredDERP
	if regions != nil {
		info.PreferredDERP = selectHome(regions, previous.PreferredDERP, scores)
	}
	info.add(inet4.mapped, endpointSTUN)
	info.add(inet6.mapped, endpointSTUN)
	if port := active.sockets[0].localPort; info.MappingVariesByDestIP && port != 0 {
		info.add(netip.AddrPortFrom(inet4.mapped.Addr(), port), endpointSTUNLocalPort)
	}
	return info, [2]netip.AddrPort{inet4.server, inet6.server}
}

func regionsToMeasure(regions *derp.Map, previous *NetworkInfo, all bool) []*derp.Region {
	if regions == nil {
		return nil
	}
	var candidates []*derp.Region
	for _, region := range regions.Regions {
		if !region.NoMeasureNoHome && len(region.Nodes) != 0 {
			candidates = append(candidates, region)
		}
	}
	if all || len(candidates) <= 3 {
		return candidates
	}
	latency := func(region *derp.Region) float64 {
		if region.RegionID == previous.PreferredDERP {
			return 0
		}
		name := strconv.Itoa(region.RegionID)
		best := math.MaxFloat64
		for _, suffix := range []string{"-v4", "-v6"} {
			if score := previous.DERPLatency[name+suffix]; score > 0 {
				best = min(score, best)
			}
		}
		return best
	}
	slices.SortFunc(candidates, func(a, b *derp.Region) int {
		return cmp.Compare(latency(a), latency(b))
	})
	return candidates[:3]
}

func selectHome(regions *derp.Map, previous int, latencies map[int]float64) int {
	if regions == nil {
		return 0
	}
	var home, fallback int
	best := math.MaxFloat64
	for id, region := range regions.Regions {
		if region.NoMeasureNoHome || region.Avoid || !common.Any(region.Nodes, func(node *derp.Node) bool { return !node.STUNOnly }) {
			continue
		}
		if fallback == 0 || id == previous || fallback != previous && id < fallback {
			fallback = id
		}
		score, measured := latencies[id]
		if !measured {
			continue
		}
		if params := regions.HomeParams; params != nil && params.RegionScore[id] > 0 {
			score *= params.RegionScore[id]
		}
		if id == previous {
			score *= 0.8
		}
		if score < best {
			home, best = id, score
		}
	}
	return cmp.Or(home, fallback)
}
