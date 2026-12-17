package tailnetlock

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base32"
	"maps"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"

	"github.com/fxamacker/cbor/v2"
	"github.com/hdevalence/ed25519consensus"
	"golang.org/x/crypto/blake2s"
)

const (
	addKey     = 1
	removeKey  = 2
	noOp       = 3
	updateKey  = 4
	checkpoint = 5
)

var (
	encoder = common.Must1(cbor.CTAP2EncOptions().EncMode())
	decoder = common.Must1(cbor.DecOptions{
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
		IndefLength:      cbor.IndefLengthForbidden,
		TagsMd:           cbor.TagsForbidden,
		MaxNestedLevels:  16,
		MaxArrayElements: 4096,
		MaxMapPairs:      1024,
	}.DecMode())
	hashEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)
)

type update struct {
	Kind       uint8             `cbor:"1,keyasint"`
	Parent     []byte            `cbor:"2,keyasint"`
	Key        *authorityKey     `cbor:"3,keyasint,omitempty"`
	KeyID      []byte            `cbor:"4,keyasint,omitempty"`
	State      *checkpointState  `cbor:"5,keyasint,omitempty"`
	Votes      *uint             `cbor:"6,keyasint,omitempty"`
	Meta       map[string]string `cbor:"7,keyasint,omitempty"`
	Signatures []endorsement     `cbor:"23,keyasint,omitempty"`
}

type authorityKey struct {
	Kind   uint8             `cbor:"1,keyasint"`
	Votes  uint              `cbor:"2,keyasint"`
	Public []byte            `cbor:"3,keyasint"`
	Meta   map[string]string `cbor:"12,keyasint,omitempty"`
}

type endorsement struct {
	KeyID     []byte `cbor:"1,keyasint"`
	Signature []byte `cbor:"2,keyasint"`
}

type checkpointState struct {
	LastHash          []byte         `cbor:"1,keyasint"`
	DisablementValues [][]byte       `cbor:"2,keyasint"`
	Keys              []authorityKey `cbor:"3,keyasint"`
	ID1               uint64         `cbor:"4,keyasint,omitempty"`
	ID2               uint64         `cbor:"5,keyasint,omitempty"`
}

type trust struct {
	id                string
	disablementValues [][]byte
	keys              map[string]authorityKey
}

func (k authorityKey) validate() error {
	if k.Kind != 1 || len(k.Public) != ed25519.PublicKeySize {
		return E.New("invalid Tailnet Lock signing key")
	}
	if k.Votes == 0 || k.Votes > 4096 {
		return E.New("invalid signing key weight")
	}
	size := 0
	for name, value := range k.Meta {
		size += len(name) + len(value)
	}
	if size > 512 {
		return E.New("oversized signing key metadata")
	}
	return nil
}

func (s *checkpointState) trust() (trust, error) {
	if s.LastHash != nil || len(s.Keys) == 0 || len(s.Keys) > 512 || len(s.DisablementValues) == 0 || len(s.DisablementValues) > 32 {
		return trust{}, E.New("invalid authority checkpoint")
	}
	values := make(map[string]bool, len(s.DisablementValues))
	for _, value := range s.DisablementValues {
		if len(value) != 32 || values[string(value)] {
			return trust{}, E.New("invalid disablement value")
		}
		values[string(value)] = true
	}
	keys := make(map[string]authorityKey, len(s.Keys))
	for _, key := range s.Keys {
		if err := key.validate(); err != nil {
			return trust{}, err
		}
		if _, found := keys[string(key.Public)]; found {
			return trust{}, E.New("duplicate signing key in checkpoint")
		}
		keys[string(key.Public)] = key
	}
	return trust{
		id:                F.ToString(s.ID1, ":", s.ID2),
		keys:              keys,
		disablementValues: s.DisablementValues,
	}, nil
}

func (u update) weight(parent trust) (uint, error) {
	signatures := u.Signatures
	if len(signatures) == 0 {
		return 0, E.New("unsigned authority update")
	}
	u.Signatures = nil
	digest := blake2s.Sum256(common.Must1(encoder.Marshal(u)))
	var weight uint
	seen := make(map[string]bool, len(signatures))
	for _, signature := range signatures {
		id := string(signature.KeyID)
		key, found := parent.keys[id]
		if !found || !ed25519consensus.Verify(key.Public, digest[:], signature.Signature) {
			return 0, E.New("invalid authority signature")
		}
		if !seen[id] {
			seen[id] = true
			weight += key.Votes
		}
	}
	return weight, nil
}

func (u *update) apply(parent trust) (trust, error) {
	if (u.Key != nil) != (u.Kind == addKey) || (u.State != nil) != (u.Kind == checkpoint) ||
		(u.KeyID != nil) != (u.Kind == removeKey || u.Kind == updateKey) ||
		(u.Votes != nil || u.Meta != nil) != (u.Kind == updateKey) {
		return trust{}, E.New("invalid authority update fields")
	}
	switch u.Kind {
	case checkpoint:
		next, err := u.State.trust()
		if err != nil {
			return trust{}, err
		}
		if parent.id != "" && parent.id != next.id {
			return trust{}, E.New("Tailnet Lock authority changed")
		}
		return next, nil
	case addKey:
		if err := u.Key.validate(); err != nil {
			return trust{}, err
		}
		if _, found := parent.keys[string(u.Key.Public)]; found {
			return trust{}, E.New("signing key already trusted")
		}
		parent.keys = maps.Clone(parent.keys)
		parent.keys[string(u.Key.Public)] = *u.Key
	case removeKey, updateKey:
		id := string(u.KeyID)
		key, found := parent.keys[id]
		if !found {
			return trust{}, E.New("unknown signing key")
		}
		parent.keys = maps.Clone(parent.keys)
		if u.Kind == removeKey {
			if len(parent.keys) == 1 {
				return trust{}, E.New("cannot remove final signing key")
			}
			delete(parent.keys, id)
			break
		}
		if u.Votes != nil {
			key.Votes = *u.Votes
		}
		if u.Meta != nil {
			key.Meta = u.Meta
		}
		if err := key.validate(); err != nil {
			return trust{}, err
		}
		parent.keys[id] = key
	case noOp:
	default:
		return trust{}, E.New("unsupported authority update: ", u.Kind)
	}
	return parent, nil
}

type history struct {
	updates   [][]byte
	chain     [][]byte
	hashes    []string
	ancestors []string
	trust     trust
}

type record struct {
	update
	raw    []byte
	hash   [blake2s.Size]byte
	weight uint
	trust  trust
	winner *record
}

func (r *record) preferred(other *record) bool {
	if other == nil || r.weight != other.weight {
		return other == nil || r.weight > other.weight
	}
	if (r.Kind == removeKey) != (other.Kind == removeKey) {
		return r.Kind == removeKey
	}
	return bytes.Compare(r.hash[:], other.hash[:]) < 0
}

func verifyHistory(records [][]byte, trustedAnchor bool) (*history, error) {
	var root *record
	result := &history{}
	children := make(map[string][]*record)
	seen := make(map[[blake2s.Size]byte]bool, len(records))
	for _, raw := range records {
		hash := blake2s.Sum256(raw)
		if seen[hash] {
			continue
		}
		seen[hash] = true
		result.updates = append(result.updates, raw)
		r := &record{raw: raw, hash: hash}
		if err := decoder.Unmarshal(raw, &r.update); err != nil {
			return nil, E.Cause(err, "decode authority update")
		}
		if !bytes.Equal(raw, common.Must1(encoder.Marshal(r.update))) {
			return nil, E.New("non-canonical authority update")
		}
		if root == nil {
			if r.Kind != checkpoint {
				return nil, E.New("missing authority checkpoint")
			}
			root = r
			continue
		}
		children[string(r.Parent)] = append(children[string(r.Parent)], r)
	}
	if root == nil {
		return nil, E.New("empty authority history")
	}
	rootTrust, err := root.apply(trust{})
	if err != nil {
		return nil, err
	}
	if !trustedAnchor {
		if _, err = root.update.weight(rootTrust); err != nil {
			return nil, E.Cause(err, "verify authority checkpoint")
		}
	}
	root.trust = rootTrust
	queue := []*record{root}
	for i := 0; i < len(queue); i++ {
		parent := queue[i]
		for _, child := range children[string(parent.hash[:])] {
			child.weight, err = child.update.weight(parent.trust)
			if err != nil {
				return nil, err
			}
			child.trust, err = child.apply(parent.trust)
			if err != nil {
				return nil, err
			}
			if child.preferred(parent.winner) {
				parent.winner = child
			}
			queue = append(queue, child)
		}
	}
	if len(queue) != len(seen) {
		return nil, E.New("authority update does not extend a trusted parent")
	}
	for r := root; r != nil; r = r.winner {
		result.chain = append(result.chain, r.raw)
		hash := hashEncoding.EncodeToString(r.hash[:])
		result.hashes = append(result.hashes, hash)
		if r.Kind == checkpoint {
			result.ancestors = append(result.ancestors, hash)
		}
		result.trust = r.trust
	}
	return result, nil
}
