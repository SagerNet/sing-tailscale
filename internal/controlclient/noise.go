package controlclient

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"math/bits"
	"net"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/flynn/noise"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	upgradeProtocol = "tailscale-control-protocol"
	maxRecordSize   = 4096
	headerSize      = 3
	recordType      = 4
	earlyMagic      = "\xff\xff\xffTS"
)

func (c *Client) serverKey(ctx context.Context) (key.MachinePublic, error) {
	keyURL := c.server.JoinPath("key")
	keyURL.RawQuery = "v=" + strconv.Itoa(control.CapabilityVersion)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, keyURL.String(), nil)
	if err != nil {
		return key.MachinePublic{}, err
	}
	response, err := c.http.RoundTrip(req)
	if err != nil {
		return key.MachinePublic{}, err
	}
	if response.StatusCode != http.StatusOK {
		return key.MachinePublic{}, responseError(response)
	}
	defer response.Body.Close()
	var keys struct {
		PublicKey key.MachinePublic `json:"publicKey"`
	}
	err = json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&keys)
	if err != nil {
		return key.MachinePublic{}, err
	}
	if keys.PublicKey.IsZero() {
		return key.MachinePublic{}, E.New("missing server public key")
	}
	return keys.PublicKey, nil
}

func (c *Client) dialNoise(ctx context.Context, _, _ string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	serverKey, err := c.serverKey(ctx)
	if err != nil {
		return nil, E.Cause(err, "fetch control key")
	}
	publicKey := c.options.MachineKey.Public()
	handshake, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s),
		Pattern:     noise.HandshakeIK,
		Initiator:   true,
		Prologue:    []byte("Tailscale Control Protocol v" + strconv.Itoa(control.CapabilityVersion)),
		StaticKeypair: noise.DHKey{
			Private: c.options.MachineKey[:],
			Public:  publicKey[:],
		},
		PeerStatic: serverKey[:],
	})
	if err != nil {
		return nil, err
	}
	initial, _, _, err := handshake.WriteMessage(make([]byte, 5, 101), nil)
	if err != nil {
		return nil, E.Cause(err, "initiate control handshake")
	}
	binary.BigEndian.PutUint16(initial[:2], control.CapabilityVersion)
	initial[2] = 1
	binary.BigEndian.PutUint16(initial[3:5], uint16(len(initial)-5))

	var conn net.Conn
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) { conn = info.Conn },
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.server.JoinPath("ts2021").String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", upgradeProtocol)
	req.Header.Set("X-Tailscale-Handshake", base64.StdEncoding.EncodeToString(initial))
	response, err := c.http.RoundTrip(req)
	if err != nil {
		return nil, E.Cause(err, "upgrade control connection")
	}
	if response.StatusCode != http.StatusSwitchingProtocols {
		return nil, responseError(response)
	}
	if !strings.EqualFold(response.Header.Get("Upgrade"), upgradeProtocol) {
		response.Body.Close()
		return nil, E.New("unexpected control upgrade protocol: ", response.Header.Get("Upgrade"))
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	secure, err := finishHandshake(conn, response.Body, handshake)
	if err != nil {
		response.Body.Close()
		return nil, E.Cause(err, "complete control handshake")
	}
	return secure, nil
}

func finishHandshake(conn net.Conn, reader io.Reader, handshake *noise.HandshakeState) (*noiseConn, error) {
	var header [headerSize]byte
	_, err := io.ReadFull(reader, header[:])
	if err != nil {
		return nil, err
	}
	payload := make([]byte, binary.BigEndian.Uint16(header[1:]))
	_, err = io.ReadFull(reader, payload)
	if err != nil {
		return nil, err
	}
	if header[0] == 3 {
		return nil, E.New("control handshake rejected: ", string(payload))
	}
	if header[0] != 2 || len(payload) != 48 {
		return nil, E.New("invalid control handshake response")
	}
	_, send, receive, err := handshake.ReadMessage(nil, payload)
	if err != nil {
		return nil, err
	}
	return &noiseConn{
		Conn:      conn,
		reader:    recordReader{source: reader, cipher: receive.Cipher()},
		cipher:    send.Cipher(),
		readEarly: true,
	}, nil
}

// TS2021 encodes record counters in network byte order. Noise ChaChaPoly uses little endian.
type noiseConn struct {
	net.Conn
	reader    recordReader
	readEarly bool
	cipher    noise.Cipher
	counter   uint64
	packet    [maxRecordSize]byte
}

func (c *noiseConn) Read(data []byte) (int, error) {
	if c.readEarly {
		c.readEarly = false
		var header [9]byte
		_, err := io.ReadFull(&c.reader, header[:])
		if err != nil {
			return 0, err
		}
		if bytes.Equal(header[:5], []byte(earlyMagic)) {
			length := binary.BigEndian.Uint32(header[5:])
			_, err = io.CopyN(io.Discard, &c.reader, int64(length))
			if err != nil {
				return 0, err
			}
		} else {
			c.reader.pending = append(header[:], c.reader.pending...)
		}
	}
	return c.reader.Read(data)
}

func (c *noiseConn) Write(data []byte) (int, error) {
	var written int
	for len(data) != 0 {
		size := min(len(data), maxRecordSize-headerSize-chacha20poly1305.Overhead)
		c.packet[0] = recordType
		binary.BigEndian.PutUint16(c.packet[1:3], uint16(size+chacha20poly1305.Overhead))
		frame := c.cipher.Encrypt(c.packet[:headerSize], bits.ReverseBytes64(c.counter), nil, data[:size])
		c.counter++
		_, err := c.Conn.Write(frame)
		if err != nil {
			return written, err
		}
		data = data[size:]
		written += size
	}
	return written, nil
}

type recordReader struct {
	source  io.Reader
	cipher  noise.Cipher
	counter uint64
	packet  [maxRecordSize]byte
	pending []byte
}

func (r *recordReader) Read(data []byte) (int, error) {
	for len(r.pending) == 0 {
		_, err := io.ReadFull(r.source, r.packet[:headerSize])
		if err != nil {
			return 0, err
		}
		size := int(binary.BigEndian.Uint16(r.packet[1:3]))
		if r.packet[0] != recordType || size > maxRecordSize-headerSize {
			return 0, E.New("invalid control record")
		}
		_, err = io.ReadFull(r.source, r.packet[:size])
		if err != nil {
			return 0, err
		}
		r.pending, err = r.cipher.Decrypt(r.packet[:0], bits.ReverseBytes64(r.counter), nil, r.packet[:size])
		if err != nil {
			return 0, err
		}
		r.counter++
	}
	n := copy(data, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}
