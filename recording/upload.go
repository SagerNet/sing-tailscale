package recording

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func connect(ctx context.Context, dialer N.Dialer, address netip.AddrPort, deadline time.Time) (*Session, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	timer := time.AfterFunc(time.Until(deadline), func() { cancel(context.DeadlineExceeded) })
	defer timer.Stop()

	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, N.NetworkTCP, M.SocksaddrFromNetIP(address))
	}
	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)
	transport := &http.Transport{DialContext: dial, Protocols: &protocols}
	baseURL := "http://" + address.String()
	path := "/v2/record"
	probeCtx, cancelProbe := context.WithTimeout(ctx, 5*time.Second)
	probe, err := http.NewRequestWithContext(probeCtx, http.MethodHead, baseURL+path, nil)
	if err != nil {
		cancelProbe()
		cancel(err)
		return nil, err
	}
	response, err := transport.RoundTrip(probe)
	cancelProbe()
	v2 := err == nil && response.StatusCode == http.StatusOK && response.ProtoMajor == 2
	if err == nil {
		response.Body.Close()
	}
	if !v2 {
		transport.CloseIdleConnections()
		transport = &http.Transport{
			DialContext:           dial,
			ExpectContinueTimeout: 30 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
		}
		path = "/record"
	}

	reader, writer := io.Pipe()
	ready := make(chan struct{}, 1)
	done := make(chan error, 1)
	if !v2 {
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			Got100Continue: func() { ready <- struct{}{} },
		})
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+path, reader)
	if err != nil {
		transport.CloseIdleConnections()
		cancel(err)
		return nil, err
	}
	if !v2 {
		request.Header.Set("Expect", "100-continue")
	}
	go func() {
		defer transport.CloseIdleConnections()
		// HTTP/2 can return response headers while its request writer is still
		// waiting on the pipe for the next terminal frame.
		stop := context.AfterFunc(ctx, func() {
			reader.CloseWithError(context.Cause(ctx))
		})
		response, err := transport.RoundTrip(request)
		if err == nil {
			switch {
			case response.StatusCode != http.StatusOK:
				err = E.New("recorder returned ", response.Status)
			case v2:
				ready <- struct{}{}
				err = readAcknowledgments(response.Body, cancel)
			}
		}
		stop()
		if cause := context.Cause(ctx); cause != nil {
			err = cause
		}
		reader.CloseWithError(err)
		if response != nil {
			response.Body.Close()
		}
		cancel(nil)
		done <- err
	}()
	select {
	case <-ready:
		return &Session{Done: done, upload: writer, encoder: json.NewEncoder(writer)}, nil
	case err = <-done:
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
}

func readAcknowledgments(body io.Reader, cancel context.CancelCauseFunc) error {
	const timeout = 30 * time.Second
	timer := time.AfterFunc(timeout, func() {
		cancel(E.New("recorder acknowledgment timeout"))
	})
	defer timer.Stop()
	decoder := json.NewDecoder(body)
	for {
		var frame struct {
			Ack   int64  `json:"ack"`
			Error string `json:"error"`
		}
		err := decoder.Decode(&frame)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if frame.Error != "" {
			return E.New("recorder: ", frame.Error)
		}
		timer.Reset(timeout)
	}
}
