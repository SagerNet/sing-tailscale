package derp

import (
	"crypto/rand"
	"encoding/binary"
	"io"

	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	serverKey     = 0x01
	clientInfo    = 0x02
	serverInfo    = 0x03
	sendPacket    = 0x04
	recvPacket    = 0x05
	keepAlive     = 0x06
	notePreferred = 0x07
	peerGone      = 0x08
	peerPresent   = 0x09
	forwardPacket = 0x0a
	watchConns    = 0x10
	closePeer     = 0x11
	ping          = 0x12
	pong          = 0x13
	health        = 0x14
	restarting    = 0x15

	version       = 2
	magic         = "DERP🔑"
	headerSize    = 5
	keySize       = len(key.NodePublic{})
	maxInfoSize   = 1 << 20
	maxPacketSize = 64 << 10
)

type frame []byte

func newFrame(kind byte, size int) frame {
	f := make(frame, headerSize+size)
	f[0] = kind
	binary.BigEndian.PutUint32(f[1:], uint32(size))
	return f
}

func (f frame) payload() []byte {
	return f[headerSize:]
}

func readFrame(reader io.Reader, limit int) (frame, error) {
	var header [headerSize]byte
	_, err := io.ReadFull(reader, header[:])
	if err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(header[1:])
	if size > uint32(limit) {
		return nil, E.New("oversized DERP frame: ", size)
	}
	f := newFrame(header[0], int(size))
	_, err = io.ReadFull(reader, f.payload())
	return f, err
}

func pingFrame() frame {
	f := newFrame(ping, 8)
	rand.Read(f.payload())
	return f
}

func packetFrame(kind byte, peer key.NodePublic, packet []byte) frame {
	f := newFrame(kind, keySize+len(packet))
	copy(f.payload(), peer[:])
	copy(f.payload()[keySize:], packet)
	return f
}
