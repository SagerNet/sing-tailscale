package tailnetlock

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"path/filepath"
	"slices"
	"sync/atomic"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service/filemanager"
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
	privateKey ed25519.PrivateKey
	path       string
	disallowed []string
	active     atomic.Pointer[history]
}

func (id *Identity) Open(ctx context.Context, directory string) (*Authority, error) {
	if id.NetworkLockKey == (PrivateKey{}) {
		_, privateKey, err := ed25519.GenerateKey(nil)
		if err != nil {
			return nil, err
		}
		copy(id.NetworkLockKey[:], privateKey)
	}
	a := &Authority{
		privateKey: id.NetworkLockKey[:],
		disallowed: id.DisallowedTKAStateIDs,
	}
	if directory == "" {
		return a, nil
	}
	a.path = filepath.Join(directory, "tailnet-lock-"+hex.EncodeToString(a.privateKey[ed25519.SeedSize:])+".json")
	data, err := filemanager.ReadFile(ctx, a.path)
	if errors.Is(err, fs.ErrNotExist) {
		return a, nil
	}
	if err != nil {
		return nil, E.Cause(err, "read Tailnet Lock state")
	}
	var saved archive
	err = json.Unmarshal(data, &saved)
	if err != nil {
		return nil, E.Cause(err, "decode Tailnet Lock state")
	}
	for _, id := range saved.Retired {
		if !slices.Contains(a.disallowed, id) {
			a.disallowed = append(a.disallowed, id)
		}
	}
	if len(saved.Chain) != 0 {
		current, err := verifyHistory(saved.Chain, true)
		if err != nil {
			return nil, E.Cause(err, "restore Tailnet Lock authority")
		}
		a.active.Store(current)
	}
	return a, nil
}

func (a *Authority) PublicKey() string {
	return "nlpub:" + hex.EncodeToString(a.privateKey[ed25519.SeedSize:])
}

type archive struct {
	Chain   [][]byte `json:",omitempty"`
	Retired []string `json:",omitempty"`
}

func (a *Authority) commit(ctx context.Context, current *history, disallowed []string) error {
	if a.path != "" {
		saved := archive{Retired: disallowed}
		if current != nil {
			saved.Chain = current.chain
		}
		data, err := json.Marshal(saved)
		if err != nil {
			return err
		}
		err = filemanager.WriteFileAtomic(ctx, a.path, data, 0o600)
		if err != nil {
			return E.Cause(err, "write Tailnet Lock state")
		}
	}
	a.disallowed = disallowed
	a.active.Store(current)
	return nil
}
