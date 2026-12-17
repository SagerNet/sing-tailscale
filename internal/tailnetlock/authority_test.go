package tailnetlock_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"testing"

	"github.com/sagernet/sing-tailscale/internal/tailnetlock"
)

func TestTailnetLockInteroperability(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("testdata/tailscale-1.106.3.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		GenesisAUM              []byte
		AddSigner, RevokeSigner tailnetlock.Offer
		Previous, Current, Peer tailnetlock.SignedNode
	}
	if err = json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	ctx, directory := t.Context(), t.TempDir()
	var identity tailnetlock.Identity
	copy(identity.NetworkLockKey[:], ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))
	open := func() *tailnetlock.Authority {
		t.Helper()
		authority, err := identity.Open(ctx, directory, "2aa1", func(ids []string) error {
			identity.DisallowedTKAStateIDs = ids
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return authority
	}
	authority := open()
	if err = authority.Bootstrap(ctx, vectors.GenesisAUM); err != nil {
		t.Fatal(err)
	}
	rotated, err := authority.Rotate(vectors.Previous.Key, vectors.Current.Key, vectors.Previous.Signature)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rotated, vectors.Current.Signature) {
		t.Fatal("rotated node signature differs from Tailscale vector")
	}
	peers := []tailnetlock.SignedNode{vectors.Previous, vectors.Peer}
	for _, step := range []struct {
		offer    tailnetlock.Offer
		rejected bool
	}{
		{vectors.AddSigner, false},
		{vectors.RevokeSigner, true},
	} {
		missing, err := authority.Merge(ctx, step.offer)
		if err != nil {
			t.Fatal(err)
		}
		if len(missing) != 0 || authority.Head() != step.offer.Head {
			t.Fatal("authority did not converge")
		}
		authority = open()
		if authority.Head() != step.offer.Head {
			t.Fatal("authority head changed on reopen")
		}
		rejected, err := authority.VerifyNodes(vectors.Current, peers)
		if err != nil {
			t.Fatal(err)
		}
		if !rejected[vectors.Previous.Key] || rejected[vectors.Peer.Key] != step.rejected {
			t.Fatalf("unexpected node authorization at %s", step.offer.Head)
		}
	}
	if err = authority.Disable(ctx, []byte("invalid")); err == nil {
		t.Fatal("accepted invalid disablement secret")
	}
	if err = authority.Disable(ctx, []byte("test vector")); err != nil {
		t.Fatal(err)
	}
	authority = open()
	if authority.Head() != "" {
		t.Fatal("retired authority is still active")
	}
	if err = authority.Bootstrap(ctx, vectors.GenesisAUM); err == nil {
		t.Fatal("accepted retired authority")
	}
}
