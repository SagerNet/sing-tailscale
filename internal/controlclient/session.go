package controlclient

import (
	"context"
	"errors"
	"math/rand/v2"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/internal/identity"
	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"
)

type Event interface {
	controlEvent()
}

type LoginRequired struct {
	URL string
}

type Registered struct {
	NodeKey           key.NodePrivate
	MachineAuthorized bool
}

type MapUpdated struct {
	Network *control.NetworkMap
}

type KeyExpired struct{}

type AccessRevoked struct{}

type LockFailed struct {
	Err error
}

func (LoginRequired) controlEvent() {}
func (Registered) controlEvent()    {}
func (MapUpdated) controlEvent()    {}
func (KeyExpired) controlEvent()    {}
func (AccessRevoked) controlEvent() {}
func (LockFailed) controlEvent()    {}

type networkReport struct {
	info          control.NetInfo
	endpoints     []netip.AddrPort
	endpointTypes []int
}

type Session struct {
	*Client
	ctx        context.Context
	profile    atomic.Pointer[identity.Profile]
	registered *Registered
	events     chan Event
	login      operation
	maps       operation

	info    atomic.Pointer[networkReport]
	exit    atomic.Pointer[string]
	changes chan struct{}
}

func NewSession(ctx context.Context, options SessionOptions) (*Session, error) {
	if options.Ephemeral {
		options.StateDirectory = ""
	}
	profile, legacyID, err := identity.Load(ctx, options.StateDirectory, options.ServerURL)
	if err != nil {
		return nil, err
	}
	authority, err := profile.Identity.Open(ctx, options.StateDirectory)
	if err != nil {
		return nil, E.Cause(err, "open Tailnet Lock authority")
	}
	if legacyID != "" {
		if err = authority.ImportLegacy(ctx, options.StateDirectory, legacyID); err != nil {
			return nil, E.Cause(err, "import Tailnet Lock authority")
		}
	}
	client, err := NewClient(Options{
		SessionOptions: options,
		MachineKey:     profile.MachineKey,
		TailnetLock:    authority,
	})
	if err != nil {
		return nil, err
	}
	s := &Session{
		Client:  client,
		ctx:     ctx,
		events:  make(chan Event),
		changes: make(chan struct{}, 1),
	}
	s.profile.Store(profile)
	return s, nil
}

func (s *Session) Events() <-chan Event {
	return s.events
}

func sendEvent(ctx context.Context, events chan<- Event, event Event) bool {
	select {
	case events <- event:
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *Session) Stop() {
	s.login.stop()
	s.StopWatch()
	s.Client.Close()
}

func (s *Session) StopWatch() {
	s.maps.stop()
	s.clearEndpoints()
}

func (s *Session) stopWorkers() {
	s.login.stop()
	s.maps.stop()
}

func (s *Session) Close() error {
	s.stopWorkers()
	if s.options.Ephemeral {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), 3*time.Second)
		defer cancel()
		if err := s.expire(ctx); err != nil {
			s.options.Logger.Debug(E.Cause(err, "expire ephemeral node"))
		}
	}
	return s.Client.Close()
}

type operation struct {
	cancel context.CancelFunc
	worker sync.WaitGroup
}

func (o *operation) start(ctx context.Context, run func(context.Context)) {
	ctx, o.cancel = context.WithCancel(ctx)
	o.worker.Go(func() {
		run(ctx)
	})
}

func (o *operation) stop() {
	if o.cancel != nil {
		o.cancel()
		o.worker.Wait()
	}
}

func (s *Session) Login(interactive bool) {
	s.login.stop()
	if !interactive {
		s.maps.stop()
	}
	s.login.start(s.ctx, func(ctx context.Context) {
		if !interactive && s.registered != nil {
			sendEvent(ctx, s.events, *s.registered)
			return
		}
		s.register(ctx, interactive)
	})
}

func (s *Session) Watch(discoKey key.DiscoPublic, exitNodeID string) {
	s.stopWorkers()
	s.exit.Store(&exitNodeID)
	ended := make(chan bool, 1)
	s.maps.start(s.ctx, func(ctx context.Context) {
		expired := s.subscribe(ctx, discoKey)
		if ctx.Err() == nil {
			s.registered = nil
			ended <- expired
		}
	})
	s.login.start(s.ctx, func(ctx context.Context) {
		select {
		case <-ctx.Done():
		case expired := <-ended:
			s.register(ctx, expired)
		}
	})
}

func (s *Session) SetNetworkInfo(info control.NetInfo, endpoints []netip.AddrPort, endpointTypes []int) {
	s.info.Store(&networkReport{info: info, endpoints: endpoints, endpointTypes: endpointTypes})
	s.notify()
}

func (s *Session) clearEndpoints() {
	if previous := s.info.Load(); previous != nil {
		s.info.CompareAndSwap(previous, &networkReport{info: previous.info})
	}
}

func (s *Session) SetExitNode(stableID string) {
	if previous := s.exit.Swap(&stableID); previous == nil || *previous != stableID {
		s.notify()
	}
}

func (s *Session) notify() {
	select {
	case s.changes <- struct{}{}:
	default:
	}
}

func (s *Session) SetDNS(ctx context.Context, name, value string) error {
	return s.Client.SetDNS(ctx, s.profile.Load().NodeKey.Public(), name, value)
}

type backoff time.Duration

func (b *backoff) wait(ctx context.Context, err error) bool {
	*b = min(max(*b*2, backoff(time.Second)), backoff(time.Minute))
	delay := time.Duration(*b)/2 + rand.N(time.Duration(*b)/2)
	if response, ok := errors.AsType[*HTTPError](err); ok {
		delay = max(delay, response.RetryAfter)
	}
	select {
	case <-ctx.Done():
		return false
	case <-time.After(delay):
		return true
	}
}
