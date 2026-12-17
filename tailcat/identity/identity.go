package identity

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/netip"

	"github.com/sagernet/sing-tailscale/internal/tsaddr"
	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"
)

func DiscoKey(privateKey key.NodePrivate) key.DiscoPrivate {
	mac := hmac.New(sha256.New, privateKey[:])
	mac.Write([]byte("github.com/tailscale/tailcat disco key v1"))
	return key.NewDiscoFromSeed([32]byte(mac.Sum(nil)))
}

func Address(publicKey key.NodePublic) netip.Addr {
	address := tsaddr.IPv6.Addr().As16()
	copy(address[tsaddr.IPv6.Bits()/8:], publicKey[:])
	return netip.AddrFrom16(address)
}

func DecodeKey(value string) ([32]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return [32]byte{}, E.Cause(err, "decode base64")
	}
	if len(decoded) != 32 {
		return [32]byte{}, E.New("unexpected key length: ", len(decoded))
	}
	return [32]byte(decoded), nil
}

func EncodeKey(value [32]byte) string {
	return base64.StdEncoding.EncodeToString(value[:])
}
