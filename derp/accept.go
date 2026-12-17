package derp

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	E "github.com/sagernet/sing/common/exceptions"

	"github.com/coder/websocket"
)

var validChallenge = regexp.MustCompile(`^[-a-zA-Z0-9._:]{1,64}$`)

func (s *Server) Register(mux *http.ServeMux) {
	mux.HandleFunc("/derp", s.serve)
	mux.HandleFunc("/derp/", http.NotFound)
	mux.HandleFunc("/derp/probe", serveProbe)
	mux.HandleFunc("/derp/latency-check", serveProbe)
	mux.HandleFunc("/generate_204", serveCaptivePortalCheck)
}

func serveProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.WriteHeader(http.StatusOK)
}

func serveCaptivePortalCheck(w http.ResponseWriter, r *http.Request) {
	if challenge := r.Header.Get("X-Tailscale-Challenge"); validChallenge.MatchString(challenge) {
		w.Header().Set("X-Tailscale-Response", "response "+challenge)
	}
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate, no-transform, max-age=0")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	s.access.Lock()
	if s.ctx.Err() != nil {
		s.access.Unlock()
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	s.wait.Add(1)
	s.access.Unlock()
	defer s.wait.Done()
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	conn, err := s.upgrade(ctx, w, r)
	if err != nil {
		s.options.Logger.DebugContext(ctx, E.Cause(err, "DERP upgrade from ", r.RemoteAddr))
		return
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	address, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return
	}
	err = s.accept(ctx, cancel, conn, address, r.Header.Get("Ideal-Node") != "")
	if err != nil && !E.IsClosedOrCanceled(err) {
		s.options.Logger.DebugContext(ctx, E.Cause(err, "DERP connection from ", address))
	}
}

func (s *Server) upgrade(ctx context.Context, w http.ResponseWriter, r *http.Request) (*serverConn, error) {
	upgrade := r.Header.Get("Upgrade")
	isWebSocket := strings.EqualFold(upgrade, "websocket")
	if isWebSocket && strings.Contains(r.Header.Get("Sec-WebSocket-Protocol"), "derp") {
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{
			Subprotocols:   []string{"derp"},
			OriginPatterns: []string{"*"},
		})
		if err != nil {
			return nil, err
		}
		if ws.Subprotocol() != "derp" {
			ws.Close(websocket.StatusPolicyViolation, "missing DERP subprotocol")
			return nil, E.New("missing DERP subprotocol")
		}
		conn := websocket.NetConn(ctx, ws, websocket.MessageBinary)
		return &serverConn{frameConn: frameConn{socket: conn, reader: bufio.NewReader(conn)}}, nil
	}
	if !isWebSocket && !strings.EqualFold(upgrade, "DERP") {
		w.Header().Set("Upgrade", "DERP")
		w.WriteHeader(http.StatusUpgradeRequired)
		return nil, E.New("missing DERP upgrade")
	}
	conn, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(connectTimeout))
	if r.Header.Get("Derp-Fast-Start") != "1" {
		_, err = fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: DERP\r\nDerp-Version: %d\r\nDerp-Public-Key: %x\r\n\r\n", version, s.public[:])
		if err != nil {
			conn.Close()
			return nil, err
		}
	}
	return &serverConn{frameConn: frameConn{socket: conn, reader: buffered.Reader}}, nil
}
