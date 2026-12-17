package derp

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"

	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"
)

func presence(peer key.NodePublic, address netip.AddrPort, info clientHello, notIdeal bool) frame {
	var flags byte
	switch {
	case info.MeshKey != "":
		flags = 2
	case info.IsProber:
		flags = 4
	default:
		flags = 1
	}
	if notIdeal {
		flags |= 8
	}
	f := newFrame(peerPresent, keySize+16+2+2+len(info.AppName))
	copy(f.payload(), peer[:])
	extra := f.payload()[keySize:]
	ip := address.Addr().As16()
	copy(extra, ip[:])
	binary.BigEndian.PutUint16(extra[16:], address.Port())
	extra[18] = flags
	extra[19] = byte(len(info.AppName))
	copy(extra[20:], info.AppName)
	return f
}

func (c *serverConn) notify(update []byte) {
	if !c.outgoing.enqueue(update) {
		c.cancel()
	}
}

func (s *Server) handleMesh(peer *serverConn, f frame) {
	switch f[0] {
	case forwardPacket:
		source := key.NodePublic(f.payload())
		destination := key.NodePublic(f.payload()[keySize:])
		if recipient := s.clients[destination]; recipient != nil {
			s.deliver(source, recipient, packetFrame(recvPacket, source, f.payload()[2*keySize:]))
		}
	case watchConns:
		s.watchers[peer] = struct{}{}
		var snapshot []byte
		for _, current := range s.clients {
			snapshot = append(snapshot, current.present...)
		}
		peer.notify(snapshot)
	case closePeer:
		if target := s.clients[key.NodePublic(f.payload())]; target != nil {
			target.cancel()
		}
	}
}

func (s *Server) AddMesh(host string, dialContext func(ctx context.Context) (net.Conn, error)) error {
	if s.options.MeshKey == "" {
		return E.New("missing DERP mesh key")
	}
	s.access.Lock()
	defer s.access.Unlock()
	if s.ctx.Err() != nil {
		return net.ErrClosed
	}
	s.wait.Go(func() {
		reconnect(s.ctx, s.options.Logger, host, func() error {
			ctx, cancel := context.WithTimeout(s.ctx, connectTimeout)
			defer cancel()
			raw, err := dialContext(ctx)
			if err != nil {
				return err
			}
			conn, err := dial(ctx, raw, dialOptions{
				host:       host,
				privateKey: s.options.PrivateKey,
				meshKey:    s.options.MeshKey,
			})
			if err != nil {
				return err
			}
			if conn.peer == s.public {
				conn.Close()
				return nil
			}
			return s.watchMesh(conn)
		})
	})
	return nil
}

func (s *Server) watchMesh(conn *ClientConn) error {
	outgoing := make(outbox, queueCapacity)
	outgoing <- newFrame(watchConns, 0)
	err := runSession(s.ctx, conn, outgoing, func(f frame) error {
		s.access.Lock()
		defer s.access.Unlock()
		switch f[0] {
		case peerPresent:
			peer := key.NodePublic(f.payload())
			if peer != s.public && peer != conn.peer {
				s.remote[peer] = outgoing
			}
		case peerGone:
			peer := key.NodePublic(f.payload())
			if s.remote[peer] == outgoing {
				delete(s.remote, peer)
				s.disconnected(peer)
			}
		}
		return nil
	})
	s.access.Lock()
	for peer, route := range s.remote {
		if route == outgoing {
			delete(s.remote, peer)
			s.disconnected(peer)
		}
	}
	s.access.Unlock()
	return err
}
