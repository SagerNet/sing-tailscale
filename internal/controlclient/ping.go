package controlclient

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

type pingRequest struct {
	URL        string
	URLIsNoise bool
	Types      string
	IP         netip.Addr
	Payload    []byte
}

type PingResponse struct {
	Type           string
	IP             string  `json:",omitempty"`
	NodeIP         string  `json:",omitempty"`
	NodeName       string  `json:",omitempty"`
	Err            string  `json:",omitempty"`
	LatencySeconds float64 `json:",omitempty"`
	Endpoint       string  `json:",omitempty"`
	PeerRelay      string  `json:",omitempty"`
	DERPRegionID   int     `json:",omitempty"`
	DERPRegionCode string  `json:",omitempty"`
	PeerAPIPort    uint16  `json:",omitempty"`
	IsLocalIP      bool    `json:",omitempty"`
}

func (c *Client) answerPing(ctx context.Context, ping *pingRequest) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var transport http.RoundTripper = c.http
	if ping.URLIsNoise || ping.Types == "c2n" {
		transport = c
	}
	send := func(method, contentType string, body io.Reader) {
		request, err := http.NewRequestWithContext(ctx, method, ping.URL, body)
		if err != nil {
			return
		}
		if contentType != "" {
			request.Header.Set("Content-Type", contentType)
		}
		response, err := transport.RoundTrip(request)
		if err == nil {
			response.Body.Close()
		}
	}
	switch ping.Types {
	case "":
		send(http.MethodHead, "", nil)
	case "c2n":
		response, err := c.nodeResponse(ctx, ping.Payload)
		if err == nil {
			send(http.MethodPost, "message/http", response)
		}
	default:
		for kind := range strings.SplitSeq(ping.Types, ",") {
			var result PingResponse
			if c.options.Ping == nil {
				result.Err = "unsupported ping type"
			} else if reply, err := c.options.Ping(ctx, kind, ping.IP); err != nil {
				result.Err = err.Error()
			} else {
				result = *reply
			}
			result.Type = kind
			result.IP = ping.IP.String()
			payload, err := json.Marshal(result)
			if err == nil {
				send(http.MethodPost, "application/json", bytes.NewReader(payload))
			}
		}
	}
}
