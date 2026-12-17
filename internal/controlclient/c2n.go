package controlclient

import (
	std_bufio "bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"io"
	"net/http"
)

type nodeResponseWriter struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (w *nodeResponseWriter) Header() http.Header {
	return w.header
}

func (w *nodeResponseWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *nodeResponseWriter) Write(p []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	return w.body.Write(p)
}

func (c *Client) nodeResponse(ctx context.Context, payload []byte) (io.Reader, error) {
	writer := nodeResponseWriter{header: make(http.Header)}
	request, err := http.ReadRequest(std_bufio.NewReader(bytes.NewReader(payload)))
	if err != nil {
		writer.WriteHeader(http.StatusBadRequest)
	} else {
		defer request.Body.Close()
		c.options.C2N.ServeHTTP(&writer, request.WithContext(ctx))
	}
	response := http.Response{
		ProtoMajor:    1,
		ProtoMinor:    1,
		StatusCode:    cmp.Or(writer.status, http.StatusOK),
		Header:        writer.header,
		Body:          io.NopCloser(&writer.body),
		ContentLength: int64(writer.body.Len()),
	}
	var result bytes.Buffer
	err = response.Write(&result)
	return &result, err
}

func NewC2N() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(w, r.Body)
	})
	mux.HandleFunc("GET /posture/identity", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct{ PostureDisabled bool }{true})
	})
	update := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct{ Enabled, Supported, Started bool }{})
	}
	mux.HandleFunc("GET /update", update)
	mux.HandleFunc("POST /update", update)
	return mux
}
