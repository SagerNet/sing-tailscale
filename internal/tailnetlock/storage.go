package tailnetlock

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service/filemanager"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/crypto/blake2s"
)

type storedUpdate struct {
	Update      *cbor.RawMessage `cbor:"2,keyasint"`
	CreatedUnix int64            `cbor:"3,keyasint,omitempty"`
	PurgedUnix  int64            `cbor:"4,keyasint,omitempty"`
}

func readHistory(ctx context.Context, directory string) (*history, error) {
	root, err := filemanager.OpenRoot(ctx, directory)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	source := root.FS()
	anchor, err := fs.ReadFile(source, "last_active_ancestor")
	if err != nil {
		return nil, err
	}
	anchorHash := hashEncoding.EncodeToString(anchor)
	var records [][]byte
	var first []byte
	err = fs.WalkDir(source, ".", func(path string, file fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := file.Name()
		if file.IsDir() || len(name) != hashEncoding.EncodedLen(blake2s.Size) || path != name[:2]+"/"+name {
			return nil
		}
		data, err := fs.ReadFile(source, path)
		if err != nil {
			return err
		}
		var entry storedUpdate
		if err = decoder.Unmarshal(data, &entry); err != nil {
			return err
		}
		if entry.PurgedUnix != 0 || entry.Update == nil {
			return nil
		}
		hash := blake2s.Sum256(*entry.Update)
		if hashEncoding.EncodeToString(hash[:]) != name {
			return E.New("invalid authority update digest")
		}
		if name == anchorHash {
			first = *entry.Update
		} else {
			records = append(records, *entry.Update)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if first == nil {
		return nil, E.New("missing active authority checkpoint")
	}
	return verifyHistory(append([][]byte{first}, records...), true)
}

func (a *Authority) commit(ctx context.Context, next *history) error {
	if a.directory != "" {
		updates := next.updates
		current := a.active.Load()
		if current != nil {
			updates = updates[len(current.updates):]
		}
		if err := writeUpdates(ctx, a.directory, updates, current == nil); err != nil {
			return E.Cause(err, "write Tailnet Lock history")
		}
	}
	a.active.Store(next)
	return nil
}

func writeUpdates(ctx context.Context, directory string, updates [][]byte, bootstrap bool) error {
	if bootstrap {
		if err := filemanager.MkdirAll(ctx, directory, 0o755); err != nil {
			return err
		}
	}
	root, err := filemanager.OpenRoot(ctx, directory)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, raw := range updates {
		digest := blake2s.Sum256(raw)
		name := hashEncoding.EncodeToString(digest[:])
		if err := root.MkdirAll(name[:2], 0o755); err != nil {
			return err
		}
		message := cbor.RawMessage(raw)
		data, err := encoder.Marshal(storedUpdate{Update: &message, CreatedUnix: time.Now().Unix()})
		if err != nil {
			return err
		}
		if err := root.WriteFile(filepath.Join(name[:2], name), data, 0o644); err != nil {
			return err
		}
	}
	if bootstrap {
		anchor := blake2s.Sum256(updates[0])
		return root.WriteFile("last_active_ancestor", anchor[:], 0o644)
	}
	return nil
}
