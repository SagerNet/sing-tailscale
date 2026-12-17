package portmap

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/huin/goupnp"
	igd "github.com/huin/goupnp/dcps/internetgateway2"
	"github.com/huin/goupnp/soap"
)

type wanConnection interface {
	GetExternalIPAddressCtx(context.Context) (string, error)
	AddPortMappingCtx(context.Context, string, uint16, string, uint16, string, bool, string, uint32) error
	DeletePortMappingCtx(context.Context, string, uint16, string) error
}

func (c *client) renewUPnP(ctx context.Context, port uint16) (Mapping, time.Duration) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if c.service == nil {
		c.service = c.discoverUPnP(ctx)
		if c.service == nil {
			return Mapping{}, 0
		}
	}
	external, err := c.service.GetExternalIPAddressCtx(ctx)
	if err != nil {
		return Mapping{}, 0
	}
	ip, err := netip.ParseAddr(external)
	if err != nil || !ip.IsGlobalUnicast() || !ip.Is4() {
		return Mapping{}, 0
	}
	err = c.service.AddPortMappingCtx(ctx, "", port, "UDP", c.local.Port(), c.local.Addr().String(), true, "sing-box", requestedLifetime)
	if err != nil {
		var fault *soap.SOAPFaultError
		v2, ok := c.service.(*igd.WANIPConnection2)
		if !ok || !errors.As(err, &fault) || fault.Detail.UPnPError.Errorcode != 718 {
			return Mapping{}, 0
		}
		port, err = v2.AddAnyPortMappingCtx(ctx, "", port, "UDP", c.local.Port(), c.local.Addr().String(), true, "sing-box", requestedLifetime)
		if err != nil || port == 0 {
			return Mapping{}, 0
		}
	}
	return Mapping{Address: netip.AddrPortFrom(ip, port), Protocol: UPnP}, requestedLifetime * time.Second
}

func (c *client) searchGateway(ctx context.Context) *url.URL {
	dst := netip.AddrPortFrom(c.gateway.Addr(), 1900)
	search := "M-SEARCH * HTTP/1.1\r\nHOST: " + dst.String() + "\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
	if _, err := c.socket.WriteToUDPAddrPort([]byte(search), dst); err != nil {
		return nil
	}
	var packet []byte
	select {
	case <-ctx.Done():
		return nil
	case packet = <-c.ssdp:
	}
	discovery, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(packet)), nil)
	if err != nil {
		return nil
	}
	discovery.Body.Close()
	if discovery.StatusCode != http.StatusOK {
		return nil
	}
	location, err := url.Parse(discovery.Header.Get("Location"))
	if err != nil {
		return nil
	}
	return location
}

func (c *client) discoverUPnP(ctx context.Context) wanConnection {
	location := c.searchGateway(ctx)
	if location == nil {
		return nil
	}
	httpClient := http.Client{
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				destination := M.ParseSocksaddr(address)
				if destination.Addr != c.gateway.Addr() {
					return nil, E.New("unexpected UPnP gateway ", address)
				}
				return c.dialer.DialContext(ctx, N.NetworkTCP, destination)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, location.String(), nil)
	if err != nil {
		return nil
	}
	response, err := httpClient.Do(request)
	if err != nil {
		return nil
	}
	defer response.Body.Close()
	var root goupnp.RootDevice
	if response.StatusCode != http.StatusOK || xml.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&root) != nil {
		return nil
	}
	if root.URLBaseStr != "" {
		location, err = location.Parse(root.URLBaseStr)
		if err != nil {
			return nil
		}
	}
	root.SetURLBase(location)
	for _, urn := range []string{igd.URN_WANIPConnection_2, igd.URN_WANIPConnection_1, igd.URN_WANPPPConnection_1} {
		for _, service := range root.Device.FindService(urn) {
			if !service.ControlURL.Ok || service.ControlURL.Str == "" {
				continue
			}
			client := goupnp.ServiceClient{SOAPClient: service.NewSOAPClient(), Service: service}
			client.SOAPClient.HTTPClient = httpClient
			switch urn {
			case igd.URN_WANIPConnection_2:
				return &igd.WANIPConnection2{ServiceClient: client}
			case igd.URN_WANIPConnection_1:
				return &igd.WANIPConnection1{ServiceClient: client}
			case igd.URN_WANPPPConnection_1:
				return &igd.WANPPPConnection1{ServiceClient: client}
			}
		}
	}
	return nil
}
