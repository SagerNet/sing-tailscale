package taildrop

import (
	"io"
	"net/netip"

	"github.com/sagernet/sing-tailscale"
	"github.com/sagernet/sing-tailscale/control"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	Path = "/v0/put/"

	fileSharing       = "https://tailscale.com/cap/file-sharing"
	fileSharingSend   = "https://tailscale.com/cap/file-send"
	fileSharingTarget = "https://tailscale.com/cap/file-sharing-target"

	blockSize = 64 << 10
)

var (
	ErrCanceled        = E.New("taildrop: canceled by receiver")
	ErrFileExists      = E.New("taildrop: file already exists")
	ErrInvalidFileName = E.New("taildrop: invalid filename")

	errDisabled = E.New("taildrop: file sharing not enabled by Tailscale admin")
	errDenied   = E.New("taildrop: peer is not a permitted file target")
)

type File struct {
	Name    string
	Size    int64
	Content io.Reader
}

type blockChecksum struct {
	Checksum  string `json:"checksum"`
	Algorithm string `json:"algo"`
	Size      int    `json:"size"`
}

func Enabled(snapshot *tailscale.Snapshot) bool {
	return availability(snapshot) == nil
}

func availability(snapshot *tailscale.Snapshot) error {
	if !snapshot.Online {
		return tailscale.ErrNotReady
	}
	if !snapshot.Network.Self.HasCap(fileSharing) {
		return errDisabled
	}
	return nil
}

func authorized(snapshot *tailscale.Snapshot, peer *control.Node, address netip.Addr, capability string) bool {
	self := snapshot.Network.Self
	if self.User != 0 && self.User == peer.User && len(self.Tags) == 0 && len(peer.Tags) == 0 {
		return true
	}
	_, allowed := snapshot.PeerCapabilities(address)[capability]
	return allowed
}

func Target(snapshot *tailscale.Snapshot, peerID string) (netip.AddrPort, error) {
	if err := availability(snapshot); err != nil {
		return netip.AddrPort{}, err
	}
	peer := snapshot.PeerByID(peerID)
	if peer == nil {
		return netip.AddrPort{}, E.New("taildrop: peer not found: ", peerID)
	}
	if peer.Hostinfo.OS == "tvOS" || peer.UnsignedPeerAPIOnly {
		return netip.AddrPort{}, errDenied
	}
	target := peer.PeerAPI(snapshot.Network.Self)
	if !target.IsValid() || !authorized(snapshot, peer, target.Addr(), fileSharingTarget) {
		return netip.AddrPort{}, errDenied
	}
	return target, nil
}

func CanReceive(snapshot *tailscale.Snapshot, peer *control.Node, source netip.Addr) bool {
	return Enabled(snapshot) && peer.StableID != "" && !peer.UnsignedPeerAPIOnly && authorized(snapshot, peer, source, fileSharingSend)
}
