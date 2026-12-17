package taildrop_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/taildrop"
	N "github.com/sagernet/sing/common/network"
)

type inbox struct {
	partial []byte
	result  chan []byte
}

func (i *inbox) PartialFiles(senderID string) ([]string, error) {
	return []string{"report #1.txt"}, nil
}

func (i *inbox) OpenPartial(senderID, name string) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(i.partial)), nil
}

func (i *inbox) Receive(file taildrop.IncomingFile) error {
	data, err := io.ReadAll(file.Content)
	if err != nil {
		return err
	}
	i.result <- slices.Concat(i.partial[:file.Offset], data)
	return nil
}

func TestResumableTransfer(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	data := bytes.Repeat([]byte("file content\n"), 10000)
	receiver := &inbox{partial: data[:90000], result: make(chan []byte, 1)}
	sender := &control.Node{StableID: "sender"}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v0/put/report #1.txt" {
			http.NotFound(w, r)
			return
		}
		if err := taildrop.Serve(w, r, sender, receiver); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	target := server.Listener.Addr().(*net.TCPAddr).AddrPort()
	file := taildrop.File{Name: "report #1.txt", Size: int64(len(data)), Content: bytes.NewReader(data)}
	var progress []int64
	err := taildrop.Send(ctx, N.SystemDialer, target, file, func(sent int64) {
		progress = append(progress, sent)
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(progress) < 2 || progress[0] != int64(len(receiver.partial)) || progress[len(progress)-1] != file.Size {
		t.Fatalf("unexpected progress: %v", progress)
	}
	if !bytes.Equal(<-receiver.result, data) {
		t.Fatal("received file differs from source")
	}
}
