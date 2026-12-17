package identity

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"time"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/internal/tailnetlock"
	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service/filemanager"
)

type state struct {
	ctx      context.Context
	path     string
	server   string
	entries  map[string][]byte
	profiles map[string]json.RawMessage
	id       string
	config   config
}

type config struct {
	tailnetlock.Identity
	PrivateNodeKey key.NodePrivate
	UserProfile    control.UserProfile
	NodeID         string
}

func readState(ctx context.Context, directory, server string) (*state, error) {
	s := &state{
		ctx:      ctx,
		path:     filepath.Join(directory, "tailscaled.state"),
		server:   server,
		entries:  make(map[string][]byte),
		profiles: make(map[string]json.RawMessage),
	}
	data, err := filemanager.ReadFile(ctx, s.path)
	if err == nil {
		if err = json.Unmarshal(data, &s.entries); err != nil {
			return nil, E.Cause(err, "decode tailscaled state")
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, E.Cause(err, "read tailscaled state")
	}
	if profiles := s.entries["_profiles"]; len(profiles) != 0 {
		if err = json.Unmarshal(profiles, &s.profiles); err != nil {
			return nil, E.Cause(err, "decode Tailscale profiles")
		}
	}
	name := string(s.entries["_current-profile"])
	if data := s.entries[name]; len(data) != 0 {
		var prefs struct {
			ControlURL string
			LoggedOut  bool
			Config     config
		}
		if err = json.Unmarshal(data, &prefs); err != nil {
			return nil, E.Cause(err, "decode active Tailscale profile")
		}
		if !prefs.LoggedOut && controlURL(prefs.ControlURL) == server {
			id, ok := strings.CutPrefix(name, "profile-")
			if !ok || !filepath.IsLocal(id) || filepath.Base(id) != id || id == "." {
				return nil, E.New("invalid Tailscale profile key")
			}
			s.id, s.config = id, prefs.Config
			return s, nil
		}
	}
	for {
		var id [2]byte
		rand.Read(id[:])
		s.id = hex.EncodeToString(id[:])
		if _, exists := s.profiles[s.id]; !exists {
			return s, nil
		}
	}
}

// Keep preferences and profile fields managed by other Tailscale clients.
func updateObject(data []byte, values map[string]any) (json.RawMessage, error) {
	if len(data) != 0 {
		var previous map[string]json.RawMessage
		if err := json.Unmarshal(data, &previous); err != nil {
			return nil, err
		}
		for name, value := range previous {
			if _, updated := values[name]; !updated {
				values[name] = value
			}
		}
	}
	return json.Marshal(values)
}

func (s *state) save() error {
	name := "profile-" + s.id
	profile := map[string]any{
		"NodeID":      s.config.NodeID,
		"UserProfile": s.config.UserProfile,
	}
	if s.profiles[s.id] == nil {
		profile["ID"] = s.id
		profile["Key"] = name
		profile["Name"] = s.config.UserProfile.LoginName
		profile["ControlURL"] = s.server
		profile["Created"] = time.Now()
	}
	var err error
	s.profiles[s.id], err = updateObject(s.profiles[s.id], profile)
	if err != nil {
		return err
	}
	var prefs struct{ Config json.RawMessage }
	if data := s.entries[name]; len(data) != 0 {
		if err = json.Unmarshal(data, &prefs); err != nil {
			return err
		}
	}
	fields := map[string]any{
		"PrivateNodeKey": s.config.PrivateNodeKey,
		"NetworkLockKey": s.config.NetworkLockKey,
		"UserProfile":    s.config.UserProfile,
		"NodeID":         s.config.NodeID,
	}
	if len(s.config.DisallowedTKAStateIDs) > 0 {
		fields["DisallowedTKAStateIDs"] = s.config.DisallowedTKAStateIDs
	}
	current, err := updateObject(prefs.Config, fields)
	if err != nil {
		return err
	}
	s.entries[name], err = updateObject(s.entries[name], map[string]any{
		"ControlURL":  s.server,
		"WantRunning": true,
		"LoggedOut":   false,
		"Config":      current,
	})
	if err != nil {
		return err
	}
	s.entries["_current-profile"] = []byte(name)
	return s.write()
}

func (s *state) write() error {
	var err error
	s.entries["_profiles"], err = json.Marshal(s.profiles)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(s.entries, "", "  ")
	if err != nil {
		return err
	}
	return filemanager.WriteFile(s.ctx, s.path, data, 0o600)
}
