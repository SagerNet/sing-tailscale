package tailnetlock

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"slices"
	"strings"

	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/hdevalence/ed25519consensus"
	"golang.org/x/crypto/blake2s"
)

const (
	direct     = 1
	rotation   = 2
	credential = 3
)

type signature struct {
	Kind        uint8      `cbor:"1,keyasint"`
	NodeKey     []byte     `cbor:"2,keyasint,omitempty"`
	Signer      []byte     `cbor:"3,keyasint,omitempty"`
	Signature   []byte     `cbor:"4,keyasint,omitempty"`
	Nested      *signature `cbor:"5,keyasint,omitempty"`
	WrappingKey []byte     `cbor:"6,keyasint,omitempty"`
}

func (s signature) digest() [blake2s.Size]byte {
	s.Signature = nil
	return blake2s.Sum256(common.Must1(encoder.Marshal(s)))
}

func (s *signature) rotate(nodeKey key.NodePublic, signer ed25519.PrivateKey, next []byte) *signature {
	result := &signature{
		Kind:        rotation,
		NodeKey:     append([]byte("np"), nodeKey[:]...),
		Nested:      s,
		WrappingKey: next,
	}
	digest := result.digest()
	result.Signature = ed25519.Sign(signer, digest[:])
	return result
}

func (s *signature) publicKey() (key.NodePublic, error) {
	if len(s.NodeKey) != 34 || !bytes.HasPrefix(s.NodeKey, []byte("np")) {
		return key.NodePublic{}, E.New("invalid signed node key")
	}
	return key.NodePublic(s.NodeKey[2:]), nil
}

func (a *Authority) SignAuthKey(authKey string, nodeKey key.NodePublic) (string, []byte, error) {
	plain, wrapped, found := strings.Cut(authKey, "--TL")
	if !found {
		return plain, nil, nil
	}
	signed, private, found := strings.Cut(wrapped, "-")
	if !found {
		return "", nil, E.New("invalid wrapped auth key")
	}
	data, err := base64.RawStdEncoding.DecodeString(signed)
	if err != nil {
		return "", nil, E.Cause(err, "decode auth key signature")
	}
	var delegate signature
	if err = decoder.Unmarshal(data, &delegate); err != nil {
		return "", nil, E.Cause(err, "decode signing credential")
	}
	signer, err := base64.RawStdEncoding.DecodeString(private)
	if err != nil || len(signer) != ed25519.PrivateKeySize || !bytes.Equal(signer, ed25519.NewKeyFromSeed(signer[:ed25519.SeedSize])) {
		return "", nil, E.New("invalid auth key signer")
	}
	if delegate.Kind != credential || delegate.Nested != nil || !bytes.Equal(delegate.WrappingKey, signer[ed25519.SeedSize:]) {
		return "", nil, E.New("auth key does not match signing credential")
	}
	proof := delegate.rotate(nodeKey, signer, a.privateKey[ed25519.SeedSize:])
	return plain, common.Must1(encoder.Marshal(proof)), nil
}

func (a *Authority) Rotate(oldKey, newKey key.NodePublic, encoded []byte) ([]byte, error) {
	var previous signature
	err := decoder.Unmarshal(encoded, &previous)
	if err != nil {
		return nil, E.Cause(err, "decode previous node signature")
	}
	signedKey, err := previous.publicKey()
	if err != nil {
		return nil, err
	}
	if signedKey == newKey {
		return encoded, nil
	}
	if oldKey.IsZero() || signedKey != oldKey {
		return nil, E.New("unexpected previous node key")
	}
	if state := a.active.Load(); state != nil {
		if _, err = state.trust.verifyNode(oldKey, encoded); err != nil {
			return nil, E.Cause(err, "verify previous node signature")
		}
	}
	var chain []*signature
	anchor := -1
	for current := &previous; current != nil; current = current.Nested {
		if anchor < 0 && len(current.WrappingKey) != 0 {
			if !bytes.Equal(current.WrappingKey, a.privateKey[ed25519.SeedSize:]) {
				return nil, E.New("node rotation key mismatch")
			}
			anchor = len(chain)
		}
		chain = append(chain, current)
	}
	if anchor < 0 {
		return nil, E.New("missing node rotation key")
	}
	base := &previous
	if len(chain) >= 16 {
		base = chain[anchor]
		remaining := 15 - (len(chain) - anchor)
		if remaining < 0 {
			return nil, E.New("node signature chain cannot be extended")
		}
		for _, prior := range slices.Backward(chain[:remaining]) {
			old, err := prior.publicKey()
			if err != nil {
				return nil, err
			}
			base = base.rotate(old, a.privateKey, nil)
		}
	}
	return encoder.Marshal(base.rotate(newKey, a.privateKey, nil))
}

type lineage struct {
	owner    string
	previous []key.NodePublic
}

func (t trust) verifyNode(nodeKey key.NodePublic, encoded []byte) (lineage, error) {
	var proof signature
	if err := decoder.Unmarshal(encoded, &proof); err != nil {
		return lineage{}, E.Cause(err, "decode node signature")
	}
	actual, err := proof.publicKey()
	if err != nil || actual != nodeKey {
		return lineage{}, E.New("node signature key mismatch")
	}
	var rotations []*signature
	root := &proof
	for root.Kind == rotation {
		if root.Nested == nil {
			return lineage{}, E.New("missing rotation authorization")
		}
		rotations = append(rotations, root)
		root = root.Nested
	}
	if root.Nested != nil || root.Kind != direct && (root.Kind != credential || len(rotations) == 0) {
		return lineage{}, E.New("invalid root node signature")
	}
	signer, found := t.keys[string(root.Signer)]
	digest := root.digest()
	if !found || !ed25519consensus.Verify(signer.Public, digest[:], root.Signature) {
		return lineage{}, E.New("untrusted node signature")
	}
	var result lineage
	if root.Kind == direct && len(rotations) != 0 {
		result.owner = string(root.WrappingKey)
	}
	wrapping := root.WrappingKey
	for _, current := range slices.Backward(rotations) {
		hash := current.digest()
		if len(wrapping) != ed25519.PublicKeySize || !ed25519.Verify(wrapping, hash[:], current.Signature) {
			return lineage{}, E.New("invalid node rotation")
		}
		if current.Nested.Kind != credential {
			old, err := current.Nested.publicKey()
			if err != nil {
				return lineage{}, err
			}
			result.previous = append(result.previous, old)
		}
		if len(current.WrappingKey) != 0 {
			wrapping = current.WrappingKey
		}
	}
	return result, nil
}
