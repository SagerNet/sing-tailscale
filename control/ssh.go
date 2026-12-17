package control

import (
	"net/netip"
	"time"

	"github.com/sagernet/sing-tailscale/key"
)

type SSHPolicy struct {
	Rules []SSHRule `json:"rules"`
}

type SSHRule struct {
	RuleExpires time.Time         `json:"ruleExpires,omitzero"`
	Principals  []SSHPrincipal    `json:"principals"`
	SSHUsers    map[string]string `json:"sshUsers"`
	Action      SSHAction         `json:"action"`
	AcceptEnv   []string          `json:"acceptEnv,omitempty"`
}

type SSHPrincipal struct {
	Node      string     `json:"node,omitempty"`
	NodeIP    netip.Addr `json:"nodeIP,omitzero"`
	UserLogin string     `json:"userLogin,omitempty"`
	Any       bool       `json:"any,omitempty"`
}

type SSHAction struct {
	Message                   string                    `json:"message,omitempty"`
	Reject                    bool                      `json:"reject,omitempty"`
	Accept                    bool                      `json:"accept,omitempty"`
	HoldAndDelegate           string                    `json:"holdAndDelegate,omitempty"`
	SessionDuration           time.Duration             `json:"sessionDuration,omitempty"`
	AllowAgentForwarding      bool                      `json:"allowAgentForwarding,omitempty"`
	AllowLocalPortForwarding  bool                      `json:"allowLocalPortForwarding,omitempty"`
	AllowRemotePortForwarding bool                      `json:"allowRemotePortForwarding,omitempty"`
	Recorders                 []netip.AddrPort          `json:"recorders,omitempty"`
	OnRecordingFailure        *SSHRecorderFailureAction `json:"onRecordingFailure,omitempty"`
}

type SSHRecorderFailureAction struct {
	RejectSessionWithMessage    string `json:",omitempty"`
	TerminateSessionWithMessage string `json:",omitempty"`
	NotifyURL                   string `json:",omitempty"`
}

type SSHEventType int

const (
	SSHSessionRecordingRejected SSHEventType = iota + 1
	SSHSessionRecordingTerminated
	SSHSessionRecordingFailed
)

type SSHEvent struct {
	EventType         SSHEventType
	ConnectionID      string
	CapVersion        int
	NodeKey           key.NodePublic
	SrcNode           int64
	SSHUser           string
	LocalUser         string
	RecordingAttempts []SSHRecordingAttempt
}

type SSHRecordingAttempt struct {
	Recorder       netip.AddrPort
	FailureMessage string
}
