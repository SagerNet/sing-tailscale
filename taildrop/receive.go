package taildrop

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-tailscale/control"
)

type Receiver interface {
	PartialFiles(senderID string) ([]string, error)
	OpenPartial(senderID, name string) (io.ReadCloser, error)
	Receive(file IncomingFile) error
}

type IncomingFile struct {
	File
	Sender    *control.Node
	Offset    int64
	Interrupt func()
}

func Serve(w http.ResponseWriter, r *http.Request, sender *control.Node, receiver Receiver) error {
	name := strings.TrimPrefix(r.URL.Path, Path)
	switch r.Method {
	case http.MethodGet:
		encoder := json.NewEncoder(w)
		if name == "" {
			files, err := receiver.PartialFiles(sender.StableID)
			if err != nil {
				http.Error(w, "taildrop: list partial files", http.StatusInternalServerError)
				return err
			}
			return encoder.Encode(files)
		}
		file, err := receiver.OpenPartial(sender.StableID, name)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return nil
		case errors.Is(err, ErrInvalidFileName):
			http.Error(w, err.Error(), http.StatusBadRequest)
			return nil
		case err != nil:
			http.Error(w, "taildrop: open partial file", http.StatusInternalServerError)
			return err
		}
		defer file.Close()
		block := make([]byte, blockSize)
		for {
			n, err := io.ReadFull(file, block)
			if err == io.EOF {
				return nil
			}
			if err != nil && err != io.ErrUnexpectedEOF {
				return err
			}
			sum := sha256.Sum256(block[:n])
			err = encoder.Encode(blockChecksum{
				Checksum:  hex.EncodeToString(sum[:]),
				Algorithm: "sha256",
				Size:      n,
			})
			if err != nil || n < blockSize {
				return err
			}
		}
	case http.MethodPut:
		controller := http.NewResponseController(w)
		file := IncomingFile{
			File:      File{Name: name, Size: r.ContentLength, Content: r.Body},
			Sender:    sender,
			Interrupt: func() { controller.SetReadDeadline(time.Now()) },
		}
		if value := r.Header.Get("Range"); value != "" {
			start, hasUnit := strings.CutPrefix(value, "bytes=")
			start, openEnded := strings.CutSuffix(start, "-")
			offset, err := strconv.ParseUint(start, 10, 63)
			if !hasUnit || !openEnded || err != nil {
				http.Error(w, "invalid Range header", http.StatusBadRequest)
				return nil
			}
			file.Offset = int64(offset)
			if file.Size >= 0 {
				file.Size += file.Offset
			}
		}
		err := receiver.Receive(file)
		if err == nil {
			_, err = io.WriteString(w, "{}\n")
			return err
		}
		var status int
		switch {
		case errors.Is(err, ErrInvalidFileName):
			status = http.StatusBadRequest
		case errors.Is(err, ErrFileExists):
			status = http.StatusConflict
		case errors.Is(err, ErrCanceled):
			status = http.StatusForbidden
		default:
			http.Error(w, "taildrop: receive failed", http.StatusInternalServerError)
			return err
		}
		message := err.Error() + "\n"
		w.Header().Set("Content-Length", strconv.Itoa(len(message)))
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if r.ProtoMajor == 1 {
			w.Header().Set("Connection", "close")
		}
		w.WriteHeader(status)
		io.WriteString(w, message)
		controller.Flush()
		controller.SetReadDeadline(time.Now().Add(3 * time.Second))
		io.Copy(io.Discard, r.Body)
		return nil
	default:
		http.Error(w, "expected method GET or PUT", http.StatusMethodNotAllowed)
		return nil
	}
}
