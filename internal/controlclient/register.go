package controlclient

import (
	"context"
	"net/http"
	"time"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"
)

type RegisterRequest struct {
	NodeKey    key.NodePublic
	OldNodeKey key.NodePublic `json:",omitzero"`
	AuthKey    string         `json:"-"`
	Expiry     time.Time      `json:",omitzero"`
	Followup   string         `json:",omitempty"`
	Hostinfo   *control.Hostinfo
	Ephemeral  bool `json:",omitempty"`
}

type RegisterResponse struct {
	User              struct{ ID int64 }
	Login             control.UserProfile
	NodeKeyExpired    bool
	MachineAuthorized bool
	AuthURL           string
}

func (c *Client) Register(ctx context.Context, request RegisterRequest) (*RegisterResponse, error) {
	type authentication struct {
		AuthKey string
	}
	authKey, signature, err := c.options.TailnetLock.SignAuthKey(request.AuthKey, request.NodeKey)
	if err != nil {
		return nil, err
	}
	registration := struct {
		RegisterRequest
		Version          int
		Auth             *authentication `json:",omitempty"`
		NLKey            string
		NodeKeySignature []byte `json:",omitempty"`
	}{
		RegisterRequest:  request,
		Version:          control.CapabilityVersion,
		NLKey:            c.options.TailnetLock.PublicKey(),
		NodeKeySignature: signature,
	}
	if authKey != "" {
		registration.Auth = &authentication{AuthKey: authKey}
	}
	for {
		var result struct {
			RegisterResponse
			Error            string
			NodeKeySignature []byte
		}
		err = c.rpc(ctx, http.MethodPost, "/machine/register", registration, &result, request.OldNodeKey, request.NodeKey)
		if err != nil {
			return nil, E.Cause(err, "register node")
		}
		if result.Error != "" {
			return nil, E.New("register node: ", result.Error)
		}
		if len(result.NodeKeySignature) == 0 {
			return &result.RegisterResponse, nil
		}
		if len(registration.NodeKeySignature) != 0 {
			return nil, E.New("node rotation signature rejected")
		}
		registration.NodeKeySignature, err = c.options.TailnetLock.Rotate(request.OldNodeKey, request.NodeKey, result.NodeKeySignature)
		if err != nil {
			return nil, E.Cause(err, "rotate node signature")
		}
	}
}
