package controlclient

import (
	"context"
	"maps"
	"net/http"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/internal/tailnetlock"
	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"
)

type lockInfo struct {
	Head     string
	Disabled bool
}

type lockRequest struct {
	Version int
	NodeKey key.NodePublic
	Head    string
}

func (c *Client) syncLock(ctx context.Context, nodeKey key.NodePublic, info *lockInfo) error {
	authority := c.options.TailnetLock
	request := lockRequest{Version: control.CapabilityVersion, NodeKey: nodeKey, Head: authority.Head()}
	disabled := info == nil || info.Disabled
	if disabled && request.Head == "" {
		return nil
	}
	if !disabled {
		if info.Head == "" {
			return E.New("missing Tailnet Lock authority head")
		}
		if request.Head == info.Head {
			return nil
		}
	}
	if disabled || request.Head == "" {
		var bootstrap struct {
			GenesisAUM        []byte
			DisablementSecret []byte
		}
		err := c.rpc(ctx, http.MethodGet, "/machine/tka/bootstrap", request, &bootstrap, nodeKey)
		if err != nil {
			return err
		}
		if disabled {
			return authority.Disable(ctx, bootstrap.DisablementSecret)
		}
		if err = authority.Bootstrap(ctx, bootstrap.GenesisAUM); err != nil {
			return err
		}
		request.Head = authority.Head()
	}

	offer := struct {
		lockRequest
		Ancestors []string
	}{request, authority.Ancestors()}
	var remote tailnetlock.Offer
	err := c.rpc(ctx, http.MethodGet, "/machine/tka/sync/offer", offer, &remote, nodeKey)
	if err != nil {
		return err
	}
	missing, err := authority.Merge(ctx, remote)
	if err != nil {
		return err
	}
	request.Head = authority.Head()
	send := struct {
		lockRequest
		MissingAUMs [][]byte
		Interactive bool
	}{request, missing, false}
	var result struct {
		Head string
	}
	err = c.rpc(ctx, http.MethodGet, "/machine/tka/sync/send", send, &result, nodeKey)
	if err != nil {
		return err
	}
	if result.Head != request.Head {
		return E.New("Tailnet Lock authority has not converged")
	}
	return nil
}

func (c *Client) verifyNodes(nodeKey key.NodePublic, network *control.NetworkMap) error {
	if network.Self.Key != nodeKey {
		return E.New("unexpected local node key")
	}
	self := tailnetlock.SignedNode{Key: nodeKey, Signature: network.Self.KeySignature}
	peers := make([]tailnetlock.SignedNode, 0, len(network.Peers))
	for _, peer := range network.Peers {
		peers = append(peers, tailnetlock.SignedNode{Key: peer.Key, Signature: peer.KeySignature})
	}
	rejected, err := c.options.TailnetLock.VerifyNodes(self, peers)
	if err != nil {
		return err
	}
	if len(rejected) != 0 {
		network.Peers = maps.Clone(network.Peers)
		maps.DeleteFunc(network.Peers, func(_ int64, peer *control.Node) bool { return rejected[peer.Key] })
	}
	return nil
}
