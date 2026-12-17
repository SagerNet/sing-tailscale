package certificate

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service/filemanager"

	"golang.org/x/crypto/acme"
)

func (m *Manager) account() (*ecdsa.PrivateKey, error) {
	m.accountMu.Lock()
	defer m.accountMu.Unlock()
	path := filepath.Join(m.directory, "acme-account.key.pem")
	data, err := filemanager.ReadFile(m.ctx, path)
	if err == nil {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, E.New("invalid ACME account key")
		}
		return x509.ParseECPrivateKey(block.Bytes)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	err = filemanager.MkdirAll(m.ctx, m.directory, 0o700)
	if err != nil {
		return nil, err
	}
	account, encoded, err := newPrivateKey()
	if err != nil {
		return nil, err
	}
	err = filemanager.WriteFileAtomic(m.ctx, path, encoded, 0o600)
	if err != nil {
		return nil, err
	}
	return account, nil
}

func newPrivateKey() (*ecdsa.PrivateKey, []byte, error) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalECPrivateKey(privateKey)
	if err != nil {
		return nil, nil, err
	}
	return privateKey, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
}

func (m *Manager) issue(ctx context.Context, domain string) (*Pair, error) {
	account, err := m.account()
	if err != nil {
		return nil, E.Cause(err, "load ACME account")
	}
	client := acme.Client{Key: account, HTTPClient: m.httpClient}
	_, err = client.Register(ctx, &acme.Account{}, acme.AcceptTOS)
	if err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, E.Cause(err, "register ACME account")
	}
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(domain))
	if err != nil {
		return nil, E.Cause(err, "create ACME order")
	}
	for _, authorizationURL := range order.AuthzURLs {
		authorization, err := client.GetAuthorization(ctx, authorizationURL)
		if err != nil {
			return nil, E.Cause(err, "get ACME authorization")
		}
		if authorization.Status == acme.StatusValid {
			continue
		}
		challenge := common.Find(authorization.Challenges, func(challenge *acme.Challenge) bool {
			return challenge.Type == "dns-01"
		})
		if challenge == nil {
			return nil, E.New("missing ACME DNS-01 challenge")
		}
		record, err := client.DNS01ChallengeRecord(challenge.Token)
		if err != nil {
			return nil, err
		}
		err = m.client.SetDNS(ctx, "_acme-challenge."+strings.TrimPrefix(domain, "*."), record)
		if err != nil {
			return nil, E.Cause(err, "set ACME DNS record")
		}
		_, err = client.Accept(ctx, challenge)
		if err != nil {
			return nil, E.Cause(err, "accept ACME challenge")
		}
	}
	order, err = client.WaitOrder(ctx, order.URI)
	if err != nil {
		return nil, E.Cause(err, "authorize ACME order")
	}
	privateKey, keyPEM, err := newPrivateKey()
	if err != nil {
		return nil, err
	}
	request, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{domain}}, privateKey)
	if err != nil {
		return nil, err
	}
	chain, _, err := client.CreateCertFromOrder(ctx, order, request, true)
	if err != nil {
		return nil, E.Cause(err, "finalize ACME order")
	}
	var certPEM bytes.Buffer
	for _, certificate := range chain {
		err = pem.Encode(&certPEM, &pem.Block{Type: "CERTIFICATE", Bytes: certificate})
		if err != nil {
			return nil, err
		}
	}
	return parsePair(domain, certPEM.Bytes(), keyPEM)
}
