package controlclient

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/internal/identity"
	"github.com/sagernet/sing-tailscale/internal/tailnetlock"
	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const DefaultServerURL = identity.DefaultServerURL

type SessionOptions struct {
	ServerURL      string
	StateDirectory string
	AuthKey        string
	Ephemeral      bool
	Hostinfo       control.Hostinfo
	Logger         logger.ContextLogger
	Dialer         N.Dialer
	TLSConfig      *tls.Config
	OnBrowseURL    func(string)
	C2N            *http.ServeMux
	Ping           func(context.Context, string, netip.Addr) (*PingResponse, error)
}

type Options struct {
	SessionOptions
	MachineKey  key.MachinePrivate
	TailnetLock *tailnetlock.Authority
}

type Client struct {
	options Options
	server  *url.URL
	http    *http.Transport
	noise   *http.Transport
}

func NewClient(options Options) (*Client, error) {
	server, err := url.Parse(options.ServerURL)
	if err != nil {
		return nil, E.Cause(err, "parse control URL")
	}
	if server.Hostname() == "" || (server.Scheme != "https" && server.Scheme != "http") {
		return nil, E.New("invalid control URL: ", options.ServerURL)
	}
	client := &Client{
		options: options,
		server:  server,
		http: &http.Transport{
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				return options.Dialer.DialContext(ctx, network, M.ParseSocksaddr(address))
			},
			TLSClientConfig: options.TLSConfig,
			IdleConnTimeout: time.Minute,
		},
	}
	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)
	client.noise = &http.Transport{
		Protocols:          &protocols,
		DialContext:        client.dialNoise,
		DisableCompression: true,
		IdleConnTimeout:    time.Minute,
		HTTP2: &http.HTTP2Config{
			SendPingTimeout: time.Minute,
			PingTimeout:     15 * time.Second,
		},
	}
	return client, nil
}

func (c *Client) closeIdleConnections() {
	c.http.CloseIdleConnections()
	c.noise.CloseIdleConnections()
}

func (c *Client) RoundTrip(request *http.Request) (*http.Response, error) {
	req := request.Clone(request.Context())
	req.URL.Scheme = "http"
	req.URL.Host = c.server.Host
	req.Host = c.server.Host
	return c.noise.RoundTrip(req)
}

type HTTPError struct {
	StatusCode int
	RetryAfter time.Duration
	message    string
}

func (e *HTTPError) Error() string {
	return F.ToString("control returned ", e.StatusCode, ": ", e.message)
}

func responseError(response *http.Response) error {
	defer response.Body.Close()
	message, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
	result := &HTTPError{
		StatusCode: response.StatusCode,
		message:    cmp.Or(strings.TrimSpace(string(message)), http.StatusText(response.StatusCode)),
	}
	if retry := response.Header.Get("Retry-After"); retry != "" {
		if seconds, err := strconv.Atoi(retry); err == nil {
			result.RetryAfter = time.Duration(seconds) * time.Second
		} else if deadline, err := http.ParseTime(retry); err == nil {
			result.RetryAfter = time.Until(deadline)
		}
	}
	return result
}

func (c *Client) request(ctx context.Context, method, path string, body any, expectedStatus int, nodeKeys ...key.NodePublic) (io.ReadCloser, error) {
	var reader io.Reader
	if body != nil {
		payload, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(payload)
	}
	request, err := http.NewRequestWithContext(ctx, method, path, reader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	for _, nodeKey := range nodeKeys {
		if !nodeKey.IsZero() {
			request.Header.Add("Ts-Lb", nodeKey.String())
		}
	}
	response, err := c.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != expectedStatus {
		return nil, responseError(response)
	}
	return response.Body, nil
}

func (c *Client) rpc(ctx context.Context, method, path string, input, output any, nodeKeys ...key.NodePublic) error {
	body, err := c.request(ctx, method, path, input, http.StatusOK, nodeKeys...)
	if err != nil {
		return E.Cause(err, path)
	}
	defer body.Close()
	err = json.NewDecoder(io.LimitReader(body, 16<<20)).Decode(output)
	if err != nil {
		return E.Cause(err, "decode ", path)
	}
	return nil
}
