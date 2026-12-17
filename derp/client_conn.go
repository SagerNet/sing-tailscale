package derp

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"time"

	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/time/rate"
)

type ClientConn struct {
	frameConn
	peer    key.NodePublic
	limiter *rate.Limiter
}

type dialOptions struct {
	host       string
	privateKey key.NodePrivate
	appName    string
	idealNode  string
	meshKey    string
}

func Dial(ctx context.Context, conn net.Conn, host string, privateKey key.NodePrivate) (*ClientConn, error) {
	return dial(ctx, conn, dialOptions{host: host, privateKey: privateKey})
}

func dial(ctx context.Context, conn net.Conn, options dialOptions) (*ClientConn, error) {
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	c := &ClientConn{frameConn: frameConn{socket: conn, reader: bufio.NewReader(conn)}}
	err := c.handshake(ctx, options)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return c, nil
}

func (c *ClientConn) handshake(ctx context.Context, options dialOptions) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+options.host+"/derp", nil)
	if err != nil {
		return err
	}
	request.Header.Set("Connection", "Upgrade")
	request.Header.Set("Upgrade", "DERP")
	if options.idealNode != "" {
		request.Header.Set("Ideal-Node", options.idealNode)
	}
	err = request.Write(c.socket)
	if err != nil {
		return err
	}
	response, err := http.ReadResponse(c.reader, request)
	if err != nil {
		return err
	}
	if response.StatusCode != http.StatusSwitchingProtocols {
		return E.New("DERP upgrade: ", response.Status)
	}
	greeting, err := readFrame(c.reader, maxInfoSize)
	if err != nil {
		return err
	}
	payload := greeting.payload()
	if greeting[0] != serverKey || len(payload) < len(magic)+keySize || string(payload[:len(magic)]) != magic {
		return E.New("invalid DERP server key")
	}
	c.peer = key.NodePublic(payload[len(magic):])
	shared, err := options.privateKey.Shared(c.peer)
	if err != nil {
		return err
	}
	hello, err := json.Marshal(clientHello{
		Version:     version,
		CanAckPings: true,
		MeshKey:     options.meshKey,
		AppName:     options.appName,
	})
	if err != nil {
		return err
	}
	_, err = c.socket.Write(packetFrame(clientInfo, options.privateKey.Public(), shared.Seal(hello)))
	if err != nil {
		return err
	}
	reply, err := readFrame(c.reader, maxInfoSize)
	if err != nil {
		return err
	}
	if reply[0] != serverInfo {
		return E.New("expected DERP server info")
	}
	plain, ok := shared.Open(reply.payload())
	if !ok {
		return E.New("invalid DERP server authentication")
	}
	var info serverHello
	err = json.Unmarshal(plain, &info)
	if err != nil {
		return err
	}
	if info.Version < version {
		return E.New("unsupported DERP version: ", info.Version)
	}
	if info.TokenBucketBytesPerSecond > 0 {
		c.limiter = rate.NewLimiter(rate.Limit(info.TokenBucketBytesPerSecond), info.TokenBucketBytesBurst)
	}
	return nil
}

func (c *ClientConn) Send(peer key.NodePublic, packet []byte) error {
	if len(packet) > maxPacketSize {
		return E.New("oversized DERP packet")
	}
	return c.write(packetFrame(sendPacket, peer, packet))
}

func (c *ClientConn) Receive() (key.NodePublic, []byte, error) {
	for {
		f, err := c.read()
		if err != nil {
			return key.NodePublic{}, nil, err
		}
		if f[0] == recvPacket {
			return key.NodePublic(f.payload()), f.payload()[keySize:], nil
		}
	}
}

func (c *ClientConn) read() (frame, error) {
	c.socket.SetReadDeadline(time.Now().Add(readTimeout))
	f, err := c.frameConn.read()
	if err != nil {
		return nil, err
	}
	switch f[0] {
	case restarting:
		return nil, E.New("DERP server restarting")
	case health:
		if len(f.payload()) != 0 {
			return nil, E.New("DERP server: ", string(f.payload()))
		}
	}
	return f, nil
}

func (c *ClientConn) write(f []byte) error {
	switch f[0] {
	case sendPacket:
		if c.limiter != nil && !c.limiter.AllowN(time.Now(), len(f)) {
			return nil
		}
	case ping:
		c.socket.SetReadDeadline(time.Now().Add(checkTimeout))
	}
	return c.frameConn.write(f)
}

func (c *ClientConn) writeLoop(ctx context.Context, outgoing outbox) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case f := <-outgoing:
			err := c.write(f)
			if err != nil {
				return err
			}
		}
	}
}
