package tailcat

import (
	"bytes"
	"crypto/rand"
	"net/netip"
	"slices"

	"github.com/sagernet/sing-tailscale/derp"
	"github.com/sagernet/sing-tailscale/internal/engine"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tailscale/peer"
	"github.com/sagernet/sing-tailscale/policy"
	"github.com/sagernet/sing-tailscale/tailcat/identity"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

type server struct {
	allow        func(key.NodePublic) bool
	presharedKey [32]byte
	requests     chan request
	config       engine.Config
	byNode       map[key.NodePublic]int
}

type request struct {
	node  key.NodePublic
	disco key.DiscoPublic
}

var serverPolicy = common.Must1(policy.New([]policy.Rule{{
	SrcIPs:   []string{"::/0"},
	IPProto:  []int{6, 17},
	DstPorts: []policy.NetPortRange{{IP: "::/0", Ports: policy.PortRange{Last: 65535}}},
}}, nil))

func NewServer(options Options, region *derp.Region, allow func(key.NodePublic) bool) (*Session, error) {
	srv := &server{
		allow:        allow,
		presharedKey: options.PresharedKey,
		requests:     make(chan request, 64),
		byNode:       make(map[key.NodePublic]int),
		config:       options.config(region),
	}
	srv.config.AdvertiseRoutes = []netip.Prefix{allIPv6}
	srv.config.Policy = serverPolicy
	return newSession(options, region, srv.config, "tailcat-server", identity.DiscoKey(options.PrivateKey), srv)
}

func (srv *server) receive(_ int, source key.NodePublic, packet []byte) bool {
	payload, found := bytes.CutPrefix(packet, []byte(meowPing))
	if !found {
		return false
	}
	if len(payload) < 64 || source.IsZero() || key.NodePublic(payload) != source || !srv.allow(source) {
		return true
	}
	disco := key.DiscoPublic(payload[32:])
	if disco.IsZero() {
		return true
	}
	select {
	case srv.requests <- request{source, disco}:
	default:
	}
	return true
}

func (srv *server) run(s *Session) {
	var id [16]byte
	rand.Read(id[:])
	reply := append([]byte(meowPong), id[:]...)
	close(s.ready)
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.refresh:
			if s.suspended.Load() {
				continue
			}
			for node := range srv.byNode {
				s.engine.Discover(node)
			}
		case req := <-srv.requests:
			err := srv.register(s, req)
			if err != nil {
				s.logger.Error(E.Cause(err, "register Tailcat client ", req.node))
				continue
			}
			err = s.engine.SendDERP(s.region, req.node, reply)
			if err != nil {
				s.logger.Debug(E.Cause(err, "reply to Tailcat client ", req.node))
			}
		}
	}
}

func (srv *server) register(s *Session, req request) error {
	next := srv.config
	index, loaded := srv.byNode[req.node]
	if loaded {
		if next.Transport.Peers[index].DiscoKey == req.disco {
			return nil
		}
		next.Transport.Peers = slices.Clone(next.Transport.Peers)
		next.Transport.Peers[index].DiscoKey = req.disco
	} else {
		index = len(next.Transport.Peers)
		addresses := []netip.Prefix{prefix(req.node)}
		next.Transport.Peers = append(next.Transport.Peers, peer.Config{
			Key:          req.node,
			DiscoKey:     req.disco,
			HomeDERP:     s.region,
			Addresses:    addresses,
			AllowedIPs:   addresses,
			PresharedKey: srv.presharedKey,
		})
	}
	err := s.engine.Update(next)
	if err != nil {
		return err
	}
	srv.byNode[req.node] = index
	srv.config = next
	s.engine.Discover(req.node)
	s.logger.Info("client ", req.node, " connected")
	return nil
}
