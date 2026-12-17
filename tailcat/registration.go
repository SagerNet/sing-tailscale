package tailcat

import (
	"bytes"
	"net/netip"
	"time"

	"github.com/sagernet/sing-tailscale/derp"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tailscale/peer"
	"github.com/sagernet/sing-tailscale/policy"
	E "github.com/sagernet/sing/common/exceptions"
)

type clientRegistration struct {
	server    key.NodePublic
	request   []byte
	responses chan [16]byte
}

func newClientSession(options Options, region *derp.Region, server key.NodePublic, disco key.DiscoPublic) (*Session, error) {
	discoKey := key.NewDisco()
	localNode := options.PrivateKey.Public()
	localDisco := discoKey.Public()
	c := &clientRegistration{
		server:    server,
		request:   append(append([]byte(meowPing), localNode[:]...), localDisco[:]...),
		responses: make(chan [16]byte, 1),
	}
	config := options.config(region)
	config.Policy = new(policy.Policy)
	config.Transport.Peers = []peer.Config{{
		Key:          server,
		DiscoKey:     disco,
		HomeDERP:     region.RegionID,
		Addresses:    []netip.Prefix{prefix(server)},
		AllowedIPs:   []netip.Prefix{allIPv6},
		PresharedKey: options.PresharedKey,
	}}
	return newSession(options, region, config, "tailcat-client", discoKey, c)
}

func (c *clientRegistration) receive(_ int, source key.NodePublic, packet []byte) bool {
	payload, found := bytes.CutPrefix(packet, []byte(meowPong))
	if !found {
		return false
	}
	if source == c.server {
		var session [16]byte
		copy(session[:], payload)
		select {
		case c.responses <- session:
		default:
		}
	}
	return true
}

func (c *clientRegistration) run(s *Session) {
	const retryInterval = time.Second
	const refreshInterval = 30 * time.Second
	timer := time.NewTimer(0)
	defer timer.Stop()
	var registered bool
	var previous [16]byte
	var lastSent time.Time
	for {
		select {
		case <-s.ctx.Done():
			return
		case session := <-c.responses:
			if registered && previous != session {
				err := s.engine.RestartPeer(c.server)
				if err != nil {
					s.logger.Debug(E.Cause(err, "restart Tailcat server handshake"))
				}
			}
			s.engine.Discover(c.server)
			if !registered {
				close(s.ready)
				registered = true
			}
			previous = session
			timer.Reset(refreshInterval)
		case <-s.refresh:
			if s.suspended.Load() {
				timer.Stop()
			} else {
				timer.Reset(max(0, retryInterval-time.Since(lastSent)))
			}
		case <-timer.C:
			if s.suspended.Load() {
				continue
			}
			err := s.engine.SendDERP(s.region, c.server, c.request)
			if err != nil {
				s.logger.Debug(E.Cause(err, "register with Tailcat server"))
			}
			lastSent = time.Now()
			timer.Reset(retryInterval)
		}
	}
}
