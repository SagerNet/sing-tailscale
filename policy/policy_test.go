package policy_test

import (
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-tailscale/policy"
)

func TestAccessGrants(t *testing.T) {
	t.Parallel()
	var rules []policy.Rule
	err := json.Unmarshal([]byte(`[
		{"SrcIPs":["100.64.0.1-100.64.0.4","cap:operator"],"IPProto":[6],"DstPorts":[{"IP":"100.64.2.0/24","Ports":{"First":22,"Last":23}}]},
		{"SrcIPs":["100.64.0.0/24"],"CapGrant":[{"Dsts":["100.64.2.1/32"],"CapMap":{"file-sharing":null,"app":["read"]}}]},
		{"SrcIPs":["100.64.0.1"],"DstPorts":[{"IP":"2000::/3","Ports":{"First":0,"Last":65535}}]},
		{"SrcIPs":["100.64.0.2"],"DstPorts":[{"IP":"203.0.113.0/24","Ports":{"First":0,"Last":65535}}]}
	]`), &rules)
	if err != nil {
		t.Fatal(err)
	}
	operator := netip.MustParseAddr("100.64.1.1")
	filter, err := policy.New(rules, func(ip netip.Addr, name string) bool { return ip == operator && name == "operator" })
	if err != nil {
		t.Fatal(err)
	}
	for _, flow := range []struct {
		protocol            uint8
		source, destination string
		allowed             bool
	}{
		{6, "100.64.0.4:5000", "100.64.2.1:22", true},
		{6, "100.64.0.5:5000", "100.64.2.1:22", false},
		{6, "100.64.1.1:5000", "100.64.2.1:23", true},
		{6, "100.64.1.1:5000", "100.64.2.1:24", false},
		{17, "100.64.0.4:5000", "100.64.2.1:22", false},
	} {
		if filter.Allow(flow.protocol, netip.MustParseAddrPort(flow.source), netip.MustParseAddrPort(flow.destination)) != flow.allowed {
			t.Errorf("unexpected verdict for %+v", flow)
		}
	}
	client := netip.MustParseAddr("100.64.0.1")
	server := netip.MustParseAddr("100.64.2.1")
	if !filter.HasCap(client, server, "file-sharing") || filter.HasCap(operator, server, "file-sharing") {
		t.Error("file-sharing grant did not match its source scope")
	}
	if values := filter.Capabilities(client, server)["app"]; len(values) != 1 || string(values[0]) != `"read"` {
		t.Errorf("unexpected app grant %s", values)
	}
	if !filter.CanUseExitNode(client) || filter.CanUseExitNode(netip.MustParseAddr("100.64.0.2")) {
		t.Error("expected only the client with Internet access to use exit DNS")
	}
}
