package tailnetlock

import (
	"context"
	"crypto/subtle"
	"slices"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service/filemanager"

	"golang.org/x/crypto/argon2"
)

func (a *Authority) Head() string {
	if current := a.active.Load(); current != nil {
		return current.hashes[len(current.hashes)-1]
	}
	return ""
}

func (a *Authority) Bootstrap(ctx context.Context, genesis []byte) error {
	if a.active.Load() != nil {
		return E.New("Tailnet Lock already active")
	}
	current, err := verifyHistory([][]byte{genesis}, false)
	if err != nil {
		return err
	}
	if slices.Contains(a.disallowed, current.trust.id) {
		return E.New("retired Tailnet Lock authority")
	}
	return a.commit(ctx, current)
}

func (a *Authority) Disable(ctx context.Context, secret []byte) error {
	current := a.active.Load()
	if current == nil {
		return nil
	}
	if len(secret) != 0 {
		derived := argon2.Key(secret, []byte("tailscale network-lock disablement salt"), 4, 16*1024, 4, 32)
		for _, value := range current.trust.disablementValues {
			if subtle.ConstantTimeCompare(derived, value) == 1 {
				return a.retire(ctx, current.trust.id)
			}
		}
	}
	return E.New("invalid Tailnet Lock disablement secret")
}

func (a *Authority) retire(ctx context.Context, id string) error {
	disallowed := append(a.disallowed, id)
	if err := a.saveDisallowed(disallowed); err != nil {
		return err
	}
	if a.directory != "" {
		if err := filemanager.RemoveAll(ctx, a.directory); err != nil {
			return E.Cause(err, "remove Tailnet Lock history")
		}
	}
	a.disallowed = disallowed
	a.active.Store(nil)
	return nil
}

func (a *Authority) Ancestors() []string {
	current := a.active.Load()
	if current == nil {
		return nil
	}
	ancestors := slices.Clone(current.ancestors)
	slices.Reverse(ancestors)
	return ancestors
}

type Offer struct {
	Head        string
	Ancestors   []string
	MissingAUMs [][]byte
}

func (a *Authority) Merge(ctx context.Context, offer Offer) ([][]byte, error) {
	current := a.active.Load()
	if current == nil {
		return nil, ErrUnverified
	}
	next := current
	if len(offer.MissingAUMs) != 0 {
		var err error
		next, err = verifyHistory(slices.Concat(current.updates, offer.MissingAUMs), true)
		if err != nil {
			return nil, err
		}
	}
	common := slices.Index(next.hashes, offer.Head)
	if common < 0 {
		for _, ancestor := range offer.Ancestors {
			common = slices.Index(next.hashes, ancestor)
			if common >= 0 {
				break
			}
		}
	}
	if common < 0 {
		return nil, E.New("no shared Tailnet Lock history")
	}
	if next != current {
		if err := a.commit(ctx, next); err != nil {
			return nil, err
		}
	}
	return next.chain[common+1:], nil
}
