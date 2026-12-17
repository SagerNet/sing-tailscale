module github.com/sagernet/sing-tailscale

go 1.26.11

require (
	github.com/coder/websocket v1.8.15
	github.com/flynn/noise v1.1.0
	github.com/fxamacker/cbor/v2 v2.9.3
	github.com/gaissmai/bart v0.29.0
	github.com/hdevalence/ed25519consensus v0.2.0
	github.com/huin/goupnp v1.3.0
	github.com/klauspost/compress v1.20.2
	github.com/miekg/dns v1.1.72
	github.com/sagernet/sing v0.9.7-0.20261215065026-5380e42d66c5
	github.com/sagernet/sing-tun v0.9.7-0.20261215065202-9b1f375535b1
	github.com/sagernet/wireguard-go v0.0.8-0.20261213132850-1f513125c8ed
	go4.org/netipx v0.0.0-20260823151212-3075585bcbeb
	golang.org/x/crypto v0.59.0
	golang.org/x/sync v0.25.0
	golang.org/x/time v0.16.0
)

require (
	filippo.io/edwards25519 v1.0.0 // indirect
	github.com/google/btree v1.1.3 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	golang.org/x/mod v0.31.0 // indirect
	golang.org/x/net v0.63.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/tools v0.40.0 // indirect
	golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2 // indirect
)

replace github.com/sagernet/sing => ../sing-common-tailscale
