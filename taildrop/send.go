package taildrop

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func Send(ctx context.Context, dialer N.Dialer, target netip.AddrPort, file File, progress func(int64)) error {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, N.NetworkTCP, M.SocksaddrFromNetIP(target))
		},
	}
	defer transport.CloseIdleConnections()
	fileURL := "http://" + target.String() + Path + url.PathEscape(file.Name)
	offset, remaining, err := resume(ctx, transport, fileURL, file.Content)
	if err != nil {
		return err
	}
	if file.Size >= 0 {
		remaining = io.LimitReader(remaining, file.Size-offset)
	}
	if progress != nil {
		progress(offset)
		remaining = &progressReader{Reader: remaining, sent: offset, progress: progress}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, fileURL, io.NopCloser(remaining))
	if err != nil {
		return err
	}
	if file.Size >= 0 {
		request.ContentLength = file.Size - offset
	}
	if offset > 0 {
		request.Header.Set("Range", "bytes="+strconv.FormatInt(offset, 10)+"-")
	}
	response, err := transport.RoundTrip(request)
	if err != nil {
		return E.Cause(err, "taildrop: send ", file.Name)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		messageBytes, _ := io.ReadAll(io.LimitReader(response.Body, 1024))
		message := strings.TrimSpace(string(messageBytes))
		if message == ErrCanceled.Error() {
			return ErrCanceled
		}
		return E.New("taildrop: send ", file.Name, ": peer responded ", response.Status, ": ", message)
	}
	_, err = io.Copy(io.Discard, response.Body)
	return err
}

func resume(ctx context.Context, transport *http.Transport, fileURL string, content io.Reader) (int64, io.Reader, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, fileURL, nil)
	if err != nil {
		return 0, nil, err
	}
	response, err := transport.RoundTrip(request)
	if err != nil {
		return 0, content, nil
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return 0, content, nil
	}
	decoder := json.NewDecoder(response.Body)
	block := make([]byte, blockSize)
	var offset int64
	for {
		var remote blockChecksum
		err = decoder.Decode(&remote)
		if err != nil || remote.Algorithm != "sha256" || remote.Size <= 0 || remote.Size > blockSize {
			return offset, content, nil
		}
		n, err := io.ReadFull(content, block[:remote.Size])
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return 0, nil, E.Cause(err, "taildrop: read file")
		}
		sum := sha256.Sum256(block[:n])
		if n != remote.Size || hex.EncodeToString(sum[:]) != remote.Checksum {
			return offset, io.MultiReader(bytes.NewReader(block[:n]), content), nil
		}
		offset += int64(n)
	}
}

type progressReader struct {
	io.Reader
	sent     int64
	progress func(int64)
}

func (r *progressReader) Read(buffer []byte) (int, error) {
	n, err := r.Reader.Read(buffer)
	if n > 0 {
		r.sent += int64(n)
		r.progress(r.sent)
	}
	return n, err
}
