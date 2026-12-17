package tailscale

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/sagernet/sing-tailscale/internal/controlclient"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tailscale/transport"
	"github.com/sagernet/sing-tailscale/tunnel"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type PingResult struct {
	transport.PingResult
	DERPRegionCode string
}

func (p PingResult) PeerRelay() string {
	if p.VNI == 0 {
		return ""
	}
	return F.ToString(p.Endpoint, ":vni:", p.VNI)
}

func (c *Client) Ping(ctx context.Context, address netip.Addr) (PingResult, error) {
	current := c.current.Load()
	snapshot := current.snapshot
	if current.session == nil {
		return PingResult{}, ErrNotReady
	}
	peer, _ := snapshot.Route(address)
	if peer == nil || peer == snapshot.Network.Self {
		return PingResult{}, E.New("no peer for ", address)
	}
	return current.ping(ctx, peer.Key)
}

func (current *publication) ping(ctx context.Context, nodeKey key.NodePublic) (PingResult, error) {
	ping, err := current.session.Transport.Ping(ctx, nodeKey)
	result := PingResult{PingResult: ping}
	if regions := current.snapshot.Network.DERPMap; regions != nil && ping.DERPRegionID != 0 {
		if region := regions.Regions[ping.DERPRegionID]; region != nil {
			result.DERPRegionCode = region.RegionCode
		}
	}
	return result, err
}

func (c *Client) controlPing(ctx context.Context, kind string, address netip.Addr) (*controlclient.PingResponse, error) {
	current := c.current.Load()
	snapshot := current.snapshot
	if current.session == nil {
		return nil, ErrNotReady
	}
	peer, _ := snapshot.Route(address)
	if peer == nil {
		return nil, E.New("no peer for ", address)
	}
	response := &controlclient.PingResponse{NodeName: peer.Name}
	for _, prefix := range peer.Addresses {
		if prefix.Addr().BitLen() == address.BitLen() {
			response.NodeIP = prefix.Addr().String()
			break
		}
	}
	if peer == snapshot.Network.Self {
		response.IsLocalIP = true
		return response, nil
	}
	switch kind {
	case "disco":
		ping, err := current.ping(ctx, peer.Key)
		if err != nil {
			return nil, err
		}
		response.LatencySeconds = ping.Latency.Seconds()
		response.PeerRelay = ping.PeerRelay()
		response.DERPRegionID = ping.DERPRegionID
		response.DERPRegionCode = ping.DERPRegionCode
		if ping.VNI == 0 && ping.Endpoint.IsValid() {
			response.Endpoint = ping.Endpoint.String()
		}
	case string(tunnel.PingTSMP), string(tunnel.PingICMP):
		ping, err := current.session.Tunnel.Ping(ctx, address, tunnel.PingType(kind))
		if err != nil {
			return nil, err
		}
		response.LatencySeconds = ping.Latency.Seconds()
		response.PeerAPIPort = ping.PeerAPIPort
	case "peerapi":
		target := peer.PeerAPI(snapshot.Network.Self)
		if c.peerDialer == nil || !target.IsValid() {
			return nil, E.New("PeerAPI not available")
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+target.String()+"/", nil)
		if err != nil {
			return nil, err
		}
		client := http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return c.peerDialer.DialContext(ctx, N.NetworkTCP, M.SocksaddrFromNetIP(target))
			},
		}
		start := time.Now()
		reply, err := client.RoundTrip(request)
		if err != nil {
			return nil, err
		}
		reply.Body.Close()
		if reply.StatusCode != http.StatusOK {
			return nil, E.New("PeerAPI: ", reply.Status)
		}
		response.LatencySeconds = time.Since(start).Seconds()
		response.PeerAPIPort = target.Port()
	default:
		return nil, E.New("unsupported ping type: ", kind)
	}
	return response, nil
}
