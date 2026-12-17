package controlclient

import (
	"context"
	"net/http"

	"github.com/sagernet/sing-tailscale/control"
)

func (c *Client) SSHAction(ctx context.Context, url string) (*control.SSHAction, error) {
	var action control.SSHAction
	err := c.rpc(ctx, http.MethodGet, url, nil, &action)
	if err != nil {
		return nil, err
	}
	return &action, nil
}

func (c *Client) ReportSSHEvent(ctx context.Context, url string, event control.SSHEvent) error {
	event.CapVersion = control.CapabilityVersion
	body, err := c.request(ctx, http.MethodPost, url, event, http.StatusCreated, event.NodeKey)
	if err != nil {
		return err
	}
	return body.Close()
}
