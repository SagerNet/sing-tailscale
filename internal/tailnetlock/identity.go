package tailnetlock

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"path/filepath"
	"slices"
	"sync/atomic"

	E "github.com/sagernet/sing/common/exceptions"
)

var ErrUnverified = E.New("unverified Tailnet Lock state")

type Identity struct {
	NetworkLockKey        PrivateKey
	DisallowedTKAStateIDs []string `json:",omitempty"`
}

type PrivateKey [ed25519.PrivateKeySize]byte

func (PrivateKey) String() string {
	return "[redacted]"
}

func (k PrivateKey) MarshalText() ([]byte, error) {
	return hex.AppendEncode([]byte("nlpriv:"), k[:]), nil
}

func (k *PrivateKey) UnmarshalText(text []byte) error {
	value, found := bytes.CutPrefix(text, []byte("nlpriv:"))
	if !found || len(value) != hex.EncodedLen(len(k)) {
		return E.New("invalid Tailnet Lock private key")
	}
	_, err := hex.Decode(k[:], value)
	if err != nil {
		return err
	}
	if *k != (PrivateKey{}) && !bytes.Equal(k[:], ed25519.NewKeyFromSeed(k[:ed25519.SeedSize])) {
		return E.New("inconsistent Tailnet Lock private key")
	}
	return nil
}

type Authority struct {
	privateKey     ed25519.PrivateKey
	directory      string
	disallowed     []string
	saveDisallowed func([]string) error
	active         atomic.Pointer[history]
}

func (id *Identity) Open(ctx context.Context, directory, profileID string, saveDisallowed func([]string) error) (*Authority, error) {
	if id.NetworkLockKey == (PrivateKey{}) {
		_, privateKey, err := ed25519.GenerateKey(nil)
		if err != nil {
			return nil, err
		}
		copy(id.NetworkLockKey[:], privateKey)
	}
	a := &Authority{
		privateKey:     id.NetworkLockKey[:],
		disallowed:     id.DisallowedTKAStateIDs,
		saveDisallowed: saveDisallowed,
	}
	if directory == "" || profileID == "" {
		return a, nil
	}
	a.directory = filepath.Join(directory, "tka-profiles", profileID)
	current, err := readHistory(ctx, a.directory)
	if err != nil {
		return nil, E.Cause(err, "open Tailnet Lock history")
	}
	if current != nil && slices.Contains(a.disallowed, current.trust.id) {
		return nil, E.New("retired Tailnet Lock authority")
	}
	a.active.Store(current)
	return a, nil
}

func (a *Authority) PublicKey() string {
	return "nlpub:" + hex.EncodeToString(a.privateKey[ed25519.SeedSize:])
}
