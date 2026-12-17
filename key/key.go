package key

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/secretbox"
	"golang.org/x/crypto/salsa20/salsa" //nolint:staticcheck // NaCl box requires HSalsa20 after X25519.
)

type (
	NodePublic     = public[node]
	NodePrivate    = private[node]
	MachinePublic  = public[machine]
	MachinePrivate = private[machine]
	DiscoPublic    = public[disco]
	DiscoPrivate   = private[disco]
)

type (
	node    struct{}
	machine struct{}
	disco   struct{}
)

func (node) prefix() string    { return "nodekey:" }
func (machine) prefix() string { return "mkey:" }
func (disco) prefix() string   { return "discokey:" }

type role interface {
	prefix() string
}

type (
	public[T role]  [32]byte
	private[T role] [32]byte
)

func NewNode() NodePrivate       { return newPrivate() }
func NewMachine() MachinePrivate { return newPrivate() }
func NewDisco() DiscoPrivate     { return newPrivate() }

func NewDiscoFromSeed(seed [32]byte) DiscoPrivate { return clamp(seed) }

func newPrivate() [32]byte {
	var k [32]byte
	rand.Read(k[:])
	return clamp(k)
}

func clamp(k [32]byte) [32]byte {
	k[0] &= 248
	k[31] = k[31]&127 | 64
	return k
}

func (k public[T]) IsZero() bool  { return k == public[T]{} }
func (k private[T]) IsZero() bool { return k == private[T]{} }

func (k private[T]) Public() public[T] {
	var result [32]byte
	curve25519.ScalarBaseMult(&result, (*[32]byte)(&k))
	return result
}

type Shared struct {
	key [32]byte
}

func (k private[T]) Shared(peer public[T]) (Shared, error) {
	secret, err := curve25519.X25519(k[:], peer[:])
	if err != nil {
		return Shared{}, err
	}
	var shared Shared
	salsa.HSalsa20(&shared.key, &[16]byte{}, (*[32]byte)(secret), &salsa.Sigma)
	return shared, nil
}

func (s Shared) Seal(cleartext []byte) []byte {
	var nonce [24]byte
	rand.Read(nonce[:])
	packet := make([]byte, 0, len(nonce)+secretbox.Overhead+len(cleartext))
	packet = append(packet, nonce[:]...)
	return secretbox.Seal(packet, cleartext, &nonce, &s.key)
}

func (s Shared) Open(packet []byte) ([]byte, bool) {
	if len(packet) < 24 {
		return nil, false
	}
	return secretbox.Open(nil, packet[24:], (*[24]byte)(packet), &s.key)
}

func (k public[T]) String() string {
	text, _ := k.MarshalText()
	return string(text)
}

func (private[T]) String() string {
	return "[redacted]"
}

func (k public[T]) MarshalText() ([]byte, error) {
	var t T
	return hex.AppendEncode([]byte(t.prefix()), k[:]), nil
}

func (k *public[T]) UnmarshalText(text []byte) error {
	var t T
	return decode(k[:], text, t.prefix())
}

func (k private[T]) MarshalText() ([]byte, error) {
	return hex.AppendEncode([]byte("privkey:"), k[:]), nil
}

func (k *private[T]) UnmarshalText(text []byte) error {
	return decode(k[:], text, "privkey:")
}

func decode(dst, text []byte, prefix string) error {
	value, found := bytes.CutPrefix(text, []byte(prefix))
	if !found || len(value) != hex.EncodedLen(len(dst)) {
		return E.New("invalid key encoding, expected ", prefix, " followed by 64 hex digits")
	}
	_, err := hex.Decode(dst, value)
	return err
}
