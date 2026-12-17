package certificate

import (
	"encoding/json"
	"net/http"
	"time"
)

type status struct {
	Valid     bool      `json:",omitempty"`
	Missing   bool      `json:",omitempty"`
	Expired   bool      `json:",omitempty"`
	Error     string    `json:",omitempty"`
	NotBefore time.Time `json:",omitzero"`
	NotAfter  time.Time `json:",omitzero"`
}

func (m *Manager) serveStatus(w http.ResponseWriter, r *http.Request) {
	domain := r.URL.Query().Get("domain")
	if domain == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	m.access.Lock()
	pair, err := m.cached(domain)
	m.access.Unlock()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	var result status
	now := m.now()
	switch {
	case pair == nil:
		result = status{Missing: true, Error: "no certificate"}
	case now.Before(pair.Certificate.Leaf.NotBefore):
		result = status{Error: "certificate not yet valid"}
	case now.After(pair.Certificate.Leaf.NotAfter):
		result = status{Expired: true, Error: "certificate expired"}
	default:
		result = status{Valid: true, NotBefore: pair.Certificate.Leaf.NotBefore, NotAfter: pair.Certificate.Leaf.NotAfter}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}
