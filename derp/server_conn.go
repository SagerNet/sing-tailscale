package derp

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"net/netip"
	"regexp"
	"time"

	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"
)

type serverConn struct {
	frameConn
	ackPings bool
	key      key.NodePublic
	mesh     bool
	present  frame
	cancel   context.CancelFunc
	outgoing outbox
	sources  map[key.NodePublic]struct{}
}

var validAppName = regexp.MustCompile(`^[ -~]{0,32}$`)

func (s *Server) accept(ctx context.Context, cancel context.CancelFunc, conn *serverConn, address netip.AddrPort, notIdeal bool) error {
	conn.socket.SetDeadline(time.Now().Add(connectTimeout))
	greeting := newFrame(serverKey, len(magic)+keySize)
	copy(greeting.payload(), magic)
	copy(greeting.payload()[len(magic):], s.public[:])
	_, err := conn.socket.Write(greeting)
	if err != nil {
		return err
	}
	f, err := readFrame(conn.reader, maxInfoSize)
	if err != nil {
		return err
	}
	if f[0] != clientInfo || len(f.payload()) < keySize {
		return E.New("expected DERP client info")
	}
	conn.key = key.NodePublic(f.payload())
	shared, err := s.options.PrivateKey.Shared(conn.key)
	if err != nil {
		return err
	}
	plain, ok := shared.Open(f.payload()[keySize:])
	if !ok {
		return E.New("invalid DERP client authentication")
	}
	var info clientHello
	err = json.Unmarshal(plain, &info)
	if err != nil {
		return err
	}
	if info.Version < version || !validAppName.MatchString(info.AppName) {
		return E.New("invalid DERP client info")
	}
	mesh := info.MeshKey != ""
	if mesh {
		if subtle.ConstantTimeCompare([]byte(info.MeshKey), []byte(s.options.MeshKey)) != 1 {
			return E.New("invalid DERP mesh key")
		}
	} else if s.options.VerifyClient != nil {
		err = s.options.VerifyClient(ctx, conn.key, address.Addr().Unmap())
		if err != nil {
			return err
		}
	}
	conn.ackPings = info.CanAckPings
	conn.mesh = mesh
	conn.cancel = cancel
	conn.outgoing = make(outbox, queueCapacity)
	conn.sources = make(map[key.NodePublic]struct{})
	conn.present = presence(conn.key, address, info, notIdeal)
	s.register(conn)
	defer s.unregister(conn)
	hello, err := json.Marshal(serverHello{Version: version})
	if err != nil {
		return err
	}
	ciphertext := shared.Seal(hello)
	reply := newFrame(serverInfo, len(ciphertext))
	copy(reply.payload(), ciphertext)
	_, err = conn.socket.Write(reply)
	if err != nil {
		return err
	}
	conn.socket.SetDeadline(time.Time{})
	return runSession(ctx, conn, conn.outgoing, func(f frame) error {
		return s.handle(conn, f)
	})
}

func (c *serverConn) read() (frame, error) {
	if c.ackPings {
		c.socket.SetReadDeadline(time.Now().Add(readTimeout))
	}
	return c.frameConn.read()
}

func (c *serverConn) writeLoop(ctx context.Context, outgoing outbox) error {
	ticker := time.NewTicker(keepAliveTime)
	defer ticker.Stop()
	for {
		var f []byte
		select {
		case <-ctx.Done():
			return nil
		case f = <-outgoing:
		case <-ticker.C:
			if c.ackPings {
				f = pingFrame()
			} else {
				f = newFrame(keepAlive, 0)
			}
		}
		err := c.write(f)
		if err != nil {
			return err
		}
	}
}
