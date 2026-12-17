package identity

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/sagernet/sing-tailscale/internal/tailnetlock"
	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service/filemanager"
)

type Profile struct {
	tailnetlock.Identity
	ControlURL string
	MachineKey key.MachinePrivate
	NodeKey    key.NodePrivate `json:",omitzero"`
}

func Open(ctx context.Context, directory, server string) (*Profile, *tailnetlock.Authority, error) {
	profile, legacyID, err := load(ctx, directory, server)
	if err != nil {
		return nil, nil, err
	}
	authority, err := profile.Identity.Open(ctx, directory)
	if err != nil {
		return nil, nil, E.Cause(err, "open Tailnet Lock authority")
	}
	if legacyID != "" {
		if err = authority.ImportLegacy(ctx, directory, legacyID); err != nil {
			return nil, nil, E.Cause(err, "import Tailnet Lock authority")
		}
		if err = profile.Save(ctx, directory); err != nil {
			return nil, nil, E.Cause(err, "migrate node identity")
		}
	}
	return profile, authority, nil
}

func load(ctx context.Context, directory, server string) (*Profile, string, error) {
	server = strings.TrimRight(server, "/")
	if directory != "" {
		data, err := filemanager.ReadFile(ctx, filepath.Join(directory, "identity.json"))
		switch {
		case err == nil:
			var profile Profile
			if err = json.Unmarshal(data, &profile); err != nil {
				return nil, "", E.Cause(err, "decode node identity")
			}
			if profile.MachineKey.IsZero() {
				return nil, "", E.New("missing machine key in node identity")
			}
			if profile.ControlURL == server {
				return &profile, "", nil
			}
		case errors.Is(err, fs.ErrNotExist):
			profile, legacyID, err := loadLegacy(ctx, directory, server)
			if err != nil || profile != nil {
				return profile, legacyID, err
			}
		default:
			return nil, "", E.Cause(err, "read node identity")
		}
	}
	return &Profile{ControlURL: server, MachineKey: key.NewMachine()}, "", nil
}

func loadLegacy(ctx context.Context, directory, server string) (*Profile, string, error) {
	data, err := filemanager.ReadFile(ctx, filepath.Join(directory, "tailscaled.state"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", E.Cause(err, "read tailscaled state")
	}
	var entries map[string][]byte
	if err = json.Unmarshal(data, &entries); err != nil {
		return nil, "", E.Cause(err, "decode tailscaled state")
	}
	name := string(entries["_current-profile"])
	if len(entries[name]) == 0 {
		return nil, "", nil
	}
	var prefs struct {
		ControlURL string
		LoggedOut  bool
		Config     struct {
			tailnetlock.Identity
			PrivateNodeKey key.NodePrivate
		}
	}
	if err = json.Unmarshal(entries[name], &prefs); err != nil {
		return nil, "", E.Cause(err, "decode active Tailscale profile")
	}
	if prefs.LoggedOut || prefs.Config.PrivateNodeKey.IsZero() || strings.TrimRight(prefs.ControlURL, "/") != server {
		return nil, "", nil
	}
	profile := &Profile{Identity: prefs.Config.Identity, ControlURL: server, NodeKey: prefs.Config.PrivateNodeKey}
	if err = profile.MachineKey.UnmarshalText(entries["_machinekey"]); err != nil {
		return nil, "", E.Cause(err, "decode machine key")
	}
	return profile, strings.TrimPrefix(name, "profile-"), nil
}

func (p *Profile) Save(ctx context.Context, directory string) error {
	if directory == "" {
		return nil
	}
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return filemanager.WriteFile(ctx, filepath.Join(directory, "identity.json"), data, 0o600)
}
