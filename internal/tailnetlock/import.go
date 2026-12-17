package tailnetlock

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service/filemanager"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/crypto/blake2s"
)

func (a *Authority) ImportLegacy(ctx context.Context, directory, profile string) error {
	if a.active.Load() != nil {
		return nil
	}
	directory = filemanager.BasePath(ctx, filepath.Join(directory, "tka-profiles", profile))
	_, err := os.Stat(directory)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	anchor, err := os.ReadFile(filepath.Join(directory, "last_active_ancestor"))
	if err != nil {
		return err
	}
	root := hashEncoding.EncodeToString(anchor)
	var records [][]byte
	var first []byte
	err = filepath.WalkDir(directory, func(path string, file fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if file.IsDir() || len(file.Name()) != hashEncoding.EncodedLen(blake2s.Size) {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var entry struct {
			Update cbor.RawMessage `cbor:"2,keyasint"`
			Purged int64           `cbor:"4,keyasint"`
		}
		if err = decoder.Unmarshal(data, &entry); err != nil {
			return err
		}
		if entry.Purged != 0 {
			return nil
		}
		hash := blake2s.Sum256(entry.Update)
		if hashEncoding.EncodeToString(hash[:]) != file.Name() {
			return E.New("invalid authority update digest")
		}
		if file.Name() == root {
			first = entry.Update
		} else {
			records = append(records, entry.Update)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if first == nil {
		return E.New("missing active authority checkpoint")
	}
	current, err := verifyHistory(append([][]byte{first}, records...), true)
	if err != nil {
		return err
	}
	if slices.Contains(a.disallowed, current.trust.id) {
		return E.New("retired Tailnet Lock authority")
	}
	return a.commit(ctx, current, a.disallowed)
}
