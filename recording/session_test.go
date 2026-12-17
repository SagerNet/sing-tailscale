package recording_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-tailscale/recording"
	N "github.com/sagernet/sing/common/network"
)

func TestSession(t *testing.T) {
	t.Parallel()
	for _, version := range []string{"legacy", "v2"} {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			stream := make(chan []byte, 1)
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if version == "v2" {
					if r.URL.Path != "/v2/record" || r.ProtoMajor != 2 {
						http.NotFound(w, r)
						return
					}
					if r.Method == http.MethodHead {
						w.WriteHeader(http.StatusOK)
						return
					}
					w.(http.Flusher).Flush()
				} else if r.URL.Path != "/record" || r.Header.Get("Expect") != "100-continue" {
					http.NotFound(w, r)
					return
				}
				data, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
					return
				}
				stream <- data
				if version == "v2" {
					err = json.NewEncoder(w).Encode(map[string]int{"ack": len(data)})
					if err != nil {
						t.Error(err)
					}
				}
			}))
			protocols := new(http.Protocols)
			protocols.SetHTTP1(true)
			protocols.SetUnencryptedHTTP2(version == "v2")
			server.Config.Protocols = protocols
			server.Start()
			defer server.Close()
			address := server.Listener.Addr().(*net.TCPAddr).AddrPort()
			session, _, err := recording.Start(ctx, N.SystemDialer, []netip.AddrPort{address}, recording.Header{
				ConnectionID: "session",
				SSHUser:      "test",
				Width:        80,
				Height:       24,
			})
			if err != nil {
				t.Fatal(err)
			}
			_, err = io.WriteString(session, "output\r\n")
			if err != nil {
				t.Fatal(err)
			}
			err = session.Close()
			if err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-session.Done:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			data := <-stream
			var header recording.Header
			var event []any
			decoder := json.NewDecoder(bytes.NewReader(data))
			if err = decoder.Decode(&header); err != nil {
				t.Fatal(err)
			}
			if header.Version != 2 || header.ConnectionID != "session" || header.SSHUser != "test" || header.Width != 80 || header.Height != 24 {
				t.Fatalf("unexpected header: %+v", header)
			}
			if err = decoder.Decode(&event); err != nil {
				t.Fatal(err)
			}
			if len(event) != 3 || event[1] != "o" || event[2] != "output\r\n" {
				t.Fatalf("unexpected event: %v", event)
			}
		})
	}
}
