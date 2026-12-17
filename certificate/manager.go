package certificate

import (
	"context"
	"crypto/tls"
	"errors"
	"io/fs"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/service/filemanager"

	"golang.org/x/sync/singleflight"
)

type Client interface {
	CertificateDomains() []string
	SetDNS(ctx context.Context, name, value string) error
	HandleC2N(pattern string, handler http.Handler)
}

type Manager struct {
	ctx        context.Context
	client     Client
	directory  string
	httpClient *http.Client
	now        func() time.Time

	access    sync.Mutex
	cache     map[string]*cachedPair
	issuance  singleflight.Group
	accountMu sync.Mutex
}

type Pair struct {
	Certificate    tls.Certificate
	CertificatePEM []byte
	PrivateKeyPEM  []byte
}

type cachedPair struct {
	*Pair
	renewAfter time.Time
}

func New(ctx context.Context, client Client, directory string, httpClient *http.Client) *Manager {
	now := ntp.TimeFuncFromContext(ctx)
	if now == nil {
		now = time.Now
	}
	manager := &Manager{
		ctx:        ctx,
		client:     client,
		directory:  directory,
		httpClient: httpClient,
		now:        now,
		cache:      make(map[string]*cachedPair),
	}
	client.HandleC2N("GET /tls-cert-status", http.HandlerFunc(manager.serveStatus))
	return manager
}

func (m *Manager) Get(ctx context.Context, name string, minValidity time.Duration) (*Pair, error) {
	domains := m.client.CertificateDomains()
	if len(domains) == 0 {
		return nil, E.New("no certificate domains")
	}
	name = strings.TrimSuffix(name, ".")
	var domain string
	for _, candidate := range domains {
		label, _, _ := strings.Cut(candidate, ".")
		if strings.EqualFold(name, candidate) || strings.EqualFold(name, label) {
			domain = candidate
			break
		}
	}
	if domain == "" {
		return nil, E.New("certificate domain not authorized: ", name)
	}
	m.access.Lock()
	entry, err := m.cached(domain)
	if err != nil {
		m.access.Unlock()
		return nil, err
	}
	now := m.now()
	usable := entry != nil && !now.Before(entry.Certificate.Leaf.NotBefore) && now.Add(max(0, minValidity)).Before(entry.Certificate.Leaf.NotAfter)
	if usable {
		if minValidity != 0 || now.Before(entry.renewAfter) {
			m.access.Unlock()
			return entry.Pair, nil
		}
		entry.renewAfter = now.Add(time.Hour)
	}
	result := m.issuance.DoChan(domain, func() (any, error) {
		orderCtx, cancel := context.WithTimeout(m.ctx, 2*time.Minute)
		defer cancel()
		fresh, err := m.issue(orderCtx, domain)
		if err != nil {
			return nil, err
		}
		m.access.Lock()
		defer m.access.Unlock()
		path := m.path(domain)
		err = filemanager.WriteFile(m.ctx, path+".key", fresh.PrivateKeyPEM, 0o600)
		if err != nil {
			return nil, E.Cause(err, "save certificate private key")
		}
		err = filemanager.WriteFile(m.ctx, path+".crt", fresh.CertificatePEM, 0o644)
		if err != nil {
			return nil, E.Cause(err, "save certificate")
		}
		m.cachePair(domain, fresh)
		return fresh, nil
	})
	m.access.Unlock()
	if usable {
		return entry.Pair, nil
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case response := <-result:
		if response.Err != nil {
			return nil, response.Err
		}
		return response.Val.(*Pair), nil
	}
}

func (m *Manager) path(domain string) string {
	return filepath.Join(m.directory, strings.Replace(domain, "*.", "wildcard_.", 1))
}

func (m *Manager) cached(domain string) (*cachedPair, error) {
	if pair := m.cache[domain]; pair != nil {
		return pair, nil
	}
	if !filepath.IsLocal(domain) || filepath.Base(domain) != domain {
		return nil, E.New("invalid certificate domain")
	}
	path := m.path(domain)
	var keyPEM []byte
	certPEM, err := filemanager.ReadFile(m.ctx, path+".crt")
	if err == nil {
		keyPEM, err = filemanager.ReadFile(m.ctx, path+".key")
	}
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	pair, err := parsePair(domain, certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return m.cachePair(domain, pair), nil
}

func (m *Manager) cachePair(domain string, pair *Pair) *cachedPair {
	leaf := pair.Certificate.Leaf
	entry := &cachedPair{Pair: pair, renewAfter: leaf.NotAfter.Add(-leaf.NotAfter.Sub(leaf.NotBefore) / 3)}
	m.cache[domain] = entry
	return entry
}

func parsePair(domain string, certPEM, keyPEM []byte) (*Pair, error) {
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	err = certificate.Leaf.VerifyHostname(domain)
	if err != nil {
		return nil, err
	}
	return &Pair{
		Certificate:    certificate,
		CertificatePEM: certPEM,
		PrivateKeyPEM:  keyPEM,
	}, nil
}
