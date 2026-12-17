package control

import (
	"net/netip"
	"slices"
)

func (n *Node) ExitNodeOption() bool {
	return slices.ContainsFunc(n.AllowedIPs, func(prefix netip.Prefix) bool { return prefix.Bits() == 0 })
}
