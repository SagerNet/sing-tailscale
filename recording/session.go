package recording

import (
	"context"
	"encoding/json"
	"io"
	"net/netip"
	"time"

	"github.com/sagernet/sing-tailscale/control"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

type Header struct {
	Version       int               `json:"version"`
	Width         int               `json:"width"`
	Height        int               `json:"height"`
	Timestamp     int64             `json:"timestamp"`
	Command       string            `json:"command,omitempty"`
	Env           map[string]string `json:"env"`
	SSHUser       string            `json:"sshUser"`
	LocalUser     string            `json:"localUser"`
	SrcNode       string            `json:"srcNode"`
	SrcNodeID     string            `json:"srcNodeID"`
	SrcNodeTags   []string          `json:"srcNodeTags,omitempty"`
	SrcNodeUser   string            `json:"srcNodeUser,omitempty"`
	SrcNodeUserID int64             `json:"srcNodeUserID,omitempty"`
	ConnectionID  string            `json:"connectionID"`
}

type Session struct {
	Done <-chan error

	start   time.Time
	upload  *io.PipeWriter
	encoder *json.Encoder
}

func Start(ctx context.Context, dialer N.Dialer, recorders []netip.AddrPort, header Header) (*Session, []control.SSHRecordingAttempt, error) {
	deadline := time.Now().Add(30 * time.Second)
	attempts := make([]control.SSHRecordingAttempt, 0, len(recorders))
	var failures []error
	for _, recorder := range recorders {
		attempts = append(attempts, control.SSHRecordingAttempt{Recorder: recorder})
		session, err := connect(ctx, dialer, recorder, deadline)
		if err == nil {
			session.start = time.Now()
			header.Version = 2
			header.Timestamp = session.start.Unix()
			err = session.encoder.Encode(header)
			if err == nil {
				return session, attempts, nil
			}
			session.Close()
		}
		attempts[len(attempts)-1].FailureMessage = err.Error()
		failures = append(failures, E.Cause(err, "recorder ", recorder))
		if ctx.Err() != nil || time.Now().After(deadline) {
			break
		}
	}
	return nil, attempts, E.Errors(failures...)
}

func (s *Session) Write(output []byte) (int, error) {
	err := s.encoder.Encode([3]any{time.Since(s.start).Seconds(), "o", string(output)})
	if err != nil {
		return 0, err
	}
	return len(output), nil
}

func (s *Session) Close() error {
	return s.upload.Close()
}
