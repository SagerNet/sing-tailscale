package derp

import (
	"bufio"
	"context"
	"net"
	"sync"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/task"
)

const (
	connectTimeout = 10 * time.Second
	checkTimeout   = 5 * time.Second
	writeTimeout   = 15 * time.Second
	keepAliveTime  = 60 * time.Second
	readTimeout    = 2*keepAliveTime + writeTimeout
)

type clientHello struct {
	Version     int    `json:"version"`
	MeshKey     string `json:"meshKey,omitempty"`
	CanAckPings bool
	AppName     string `json:",omitempty"`
	IsProber    bool   `json:",omitempty"`
}

type serverHello struct {
	Version                   int `json:"version"`
	TokenBucketBytesPerSecond int `json:",omitempty"`
	TokenBucketBytesBurst     int `json:",omitempty"`
}

type frameConn struct {
	socket      net.Conn
	reader      *bufio.Reader
	writeAccess sync.Mutex
}

func (c *frameConn) Close() error {
	return c.socket.Close()
}

func (c *frameConn) read() (frame, error) {
	f, err := readFrame(c.reader, maxPacketSize+2*keySize)
	if err != nil {
		return nil, err
	}
	payload := f.payload()
	switch f[0] {
	case ping:
		if len(payload) != 8 {
			return nil, E.New("invalid DERP ping")
		}
		f[0] = pong
		err = c.write(f)
	case sendPacket, recvPacket, peerGone, peerPresent, closePeer:
		if len(payload) < keySize || len(payload) > keySize+maxPacketSize {
			return nil, E.New("invalid DERP packet length")
		}
	case forwardPacket:
		if len(payload) < 2*keySize {
			return nil, E.New("short DERP forwarding frame")
		}
	}
	return f, err
}

func (c *frameConn) write(data []byte) error {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	c.socket.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err := c.socket.Write(data)
	return err
}

const queueCapacity = 128

type outbox chan []byte

func (q outbox) enqueue(data []byte) bool {
	select {
	case q <- data:
		return true
	default:
		return false
	}
}

type session interface {
	read() (frame, error)
	writeLoop(context.Context, outbox) error
	Close() error
}

func runSession(ctx context.Context, conn session, outgoing outbox, handle func(frame) error) error {
	var group task.Group
	group.Append0(func(ctx context.Context) error {
		for {
			f, err := conn.read()
			if err != nil {
				return err
			}
			err = handle(f)
			if err != nil {
				return err
			}
		}
	})
	group.Append0(func(ctx context.Context) error {
		return conn.writeLoop(ctx, outgoing)
	})
	group.Cleanup(func() { conn.Close() })
	group.FastFail()
	return group.Run(ctx)
}

func reconnect(ctx context.Context, log logger.ContextLogger, name string, connect func() error) {
	delay := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := connect()
		if err == nil || ctx.Err() != nil {
			return
		}
		log.DebugContext(ctx, E.Cause(err, "DERP ", name))
		if time.Since(start) > keepAliveTime {
			delay = time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
			delay = min(30*time.Second, 2*delay)
		}
	}
}
