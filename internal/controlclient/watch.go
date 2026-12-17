package controlclient

import (
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/internal/tailnetlock"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/klauspost/compress/zstd"
)

func (c *Client) requestMap(ctx context.Context, request MapRequest, stream bool) (io.ReadCloser, error) {
	message := struct {
		MapRequest
		Version   int
		Stream    bool   `json:",omitempty"`
		KeepAlive bool   `json:",omitempty"`
		Compress  string `json:",omitempty"`
		OmitPeers bool   `json:",omitempty"`
		TKAHead   string `json:",omitempty"`
	}{
		MapRequest: request,
		Version:    control.CapabilityVersion,
		Stream:     stream,
		KeepAlive:  stream,
		OmitPeers:  !stream,
		TKAHead:    c.options.TailnetLock.Head(),
	}
	if stream {
		message.Compress = "zstd"
	}
	return c.request(ctx, http.MethodPost, "/machine/map", message, http.StatusOK, request.NodeKey)
}

func (c *Client) Update(ctx context.Context, request MapRequest) error {
	body, err := c.requestMap(ctx, request, false)
	if err != nil {
		return E.Cause(err, "update node")
	}
	return body.Close()
}

func (c *Client) Watch(ctx context.Context, request MapRequest, onChange func(*control.NetworkMap) error) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	const idleTimeout = 2 * time.Minute
	timeout := time.AfterFunc(idleTimeout, func() { cancel(context.DeadlineExceeded) })
	defer timeout.Stop()

	body, err := c.requestMap(ctx, request, true)
	if err != nil {
		return E.Cause(err, "watch network map")
	}
	defer body.Close()
	decoder, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(64<<20))
	if err != nil {
		return err
	}
	defer decoder.Close()

	var stream mapStream
	var lock *lockInfo
	var compressed, decoded []byte
	var lastPing, lastURL string
	for {
		var size uint32
		err = binary.Read(body, binary.LittleEndian, &size)
		if err != nil {
			return cmp.Or(context.Cause(ctx), err)
		}
		if size > 4<<20 {
			return E.New("oversized network map frame: ", size)
		}
		compressed = slices.Grow(compressed[:0], int(size))[:size]
		_, err = io.ReadFull(body, compressed)
		if err != nil {
			return cmp.Or(context.Cause(ctx), err)
		}
		timeout.Reset(idleTimeout)
		decoded, err = decoder.DecodeAll(compressed, decoded[:0])
		if err != nil {
			return E.Cause(err, "decompress network map")
		}
		var update mapResponse
		err = json.Unmarshal(decoded, &update)
		if err != nil {
			return E.Cause(err, "decode network map")
		}
		if ping := update.PingRequest; ping != nil && ping.URL != lastPing {
			lastPing = ping.URL
			go c.answerPing(ctx, ping)
		}
		if c.options.OnBrowseURL != nil && update.PopBrowserURL != "" && update.PopBrowserURL != lastURL {
			lastURL = update.PopBrowserURL
			c.options.OnBrowseURL(lastURL)
		}
		if update.KeepAlive {
			continue
		}
		if update.TKAInfo != nil {
			lock = update.TKAInfo
		}
		initial := stream.network.Self == nil
		network := stream.apply(&update)
		if network.Self == nil {
			continue
		}
		if initial || update.TKAInfo != nil {
			err = c.syncLock(ctx, request.NodeKey, lock)
		}
		if err == nil && c.options.TailnetLock.Head() != "" {
			err = c.verifyNodes(request.NodeKey, network)
		}
		if err != nil {
			return E.Cause(tailnetlock.ErrUnverified, err)
		}
		if err = onChange(network); err != nil {
			return err
		}
	}
}
