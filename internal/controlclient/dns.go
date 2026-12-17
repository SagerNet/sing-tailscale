package controlclient

import (
	"context"
	"net/http"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/key"
)

func (c *Client) SetDNS(ctx context.Context, nodeKey key.NodePublic, name, value string) error {
	request := struct {
		Version int
		NodeKey key.NodePublic
		Name    string
		Type    string
		Value   string
	}{control.CapabilityVersion, nodeKey, name, "TXT", value}
	body, err := c.request(ctx, http.MethodPost, "/machine/set-dns", request, http.StatusOK, nodeKey)
	if err != nil {
		return err
	}
	return body.Close()
}
