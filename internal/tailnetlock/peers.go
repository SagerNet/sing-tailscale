package tailnetlock

import (
	"slices"

	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"
)

type SignedNode struct {
	Key       key.NodePublic
	Signature []byte
}

func (a *Authority) VerifyNodes(self SignedNode, peers []SignedNode) (map[key.NodePublic]bool, error) {
	state := a.active.Load()
	if state == nil {
		return nil, ErrUnverified
	}
	type generation struct {
		key   key.NodePublic
		depth int
	}
	rejected := make(map[key.NodePublic]bool)
	rotations := make(map[string][]generation)
	verify := func(node SignedNode) error {
		chain, err := state.trust.verifyNode(node.Key, node.Signature)
		if err != nil {
			return err
		}
		for _, old := range chain.previous {
			rejected[old] = true
		}
		if chain.owner != "" {
			rotations[chain.owner] = append(rotations[chain.owner], generation{node.Key, len(chain.previous)})
		}
		return nil
	}
	if err := verify(self); err != nil {
		return nil, E.Cause(err, "verify local node")
	}
	for _, peer := range peers {
		if err := verify(peer); err != nil {
			rejected[peer.Key] = true
		}
	}
	for _, group := range rotations {
		group = slices.DeleteFunc(group, func(g generation) bool { return rejected[g.key] })
		if len(group) < 2 {
			continue
		}
		slices.SortFunc(group, func(a, b generation) int { return b.depth - a.depth })
		if group[0].depth != group[1].depth {
			group = group[1:]
		}
		for _, g := range group {
			rejected[g.key] = true
		}
	}
	if rejected[self.Key] {
		return nil, E.New("local node key is superseded")
	}
	return rejected, nil
}
