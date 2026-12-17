package control

import "net/netip"

type DNSConfig struct {
	Resolvers           []Resolver
	Routes              map[string][]Resolver
	FallbackResolvers   []Resolver
	Domains             []string
	Proxied             bool
	CertDomains         []string
	ExtraRecords        []DNSRecord
	ExitNodeFilteredSet []string
}

type Resolver struct {
	Addr                string
	BootstrapResolution []netip.Addr
	UseWithExitNode     bool
}

type DNSRecord struct {
	Name  string
	Type  string
	Value string
}
