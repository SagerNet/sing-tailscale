package control

import (
	"net/netip"
	"slices"
)

const (
	PeerAPIPort = 52525
	PeerAPI4    = "peerapi4"
	PeerAPI6    = "peerapi6"
	PeerAPIDNS  = "peerapi-dns-proxy"
)

func (n *Node) PeerAPI(self *Node) netip.AddrPort {
	for _, address := range n.Addresses {
		ip := address.Addr()
		if !slices.ContainsFunc(self.Addresses, func(local netip.Prefix) bool {
			return local.Addr().BitLen() == ip.BitLen()
		}) {
			continue
		}
		protocol := PeerAPI4
		if ip.Is6() {
			protocol = PeerAPI6
		}
		for _, service := range n.Hostinfo.Services {
			if service.Proto == protocol && service.Port != 0 {
				return netip.AddrPortFrom(ip, service.Port)
			}
		}
	}
	return netip.AddrPort{}
}

func (n *Node) SupportsDNSProxy() bool {
	return n.Cap >= 54 || slices.ContainsFunc(n.Hostinfo.Services, func(service Service) bool {
		return service.Proto == PeerAPIDNS && service.Port == 1
	})
}
