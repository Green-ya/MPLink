package clients

import (
	"net/netip"
	"strings"
	"testing"

	"mplink/internal/pairing"
)

func testManager(t *testing.T) *Manager {
	t.Helper()
	m, err := NewManager(netip.MustParsePrefix("10.10.1.0/24"), nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return m
}

func TestCreateAllocatesSequentially(t *testing.T) {
	m := testManager(t)
	c1, err := m.Create("laptop", "gw.example:51820", "")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	c2, err := m.Create("mikrotik", "gw.example:51820", "")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if c1.Address != "10.10.1.2/32" || c2.Address != "10.10.1.3/32" {
		t.Fatalf("addresses: %s, %s", c1.Address, c2.Address)
	}
	if c1.PublicKey == "" || c1.PrivateKey == "" || c1.PublicKey == c2.PublicKey {
		t.Fatalf("keys not generated distinctly: %+v / %+v", c1, c2)
	}
	if c1.CreatedAt == 0 {
		t.Fatalf("CreatedAt not set")
	}
}

func TestCreateDuplicateName(t *testing.T) {
	m := testManager(t)
	if _, err := m.Create("laptop", "e:1", ""); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := m.Create("laptop", "e:1", ""); err == nil {
		t.Fatalf("duplicate name must fail")
	}
}

func TestDeleteFreesAddress(t *testing.T) {
	m := testManager(t)
	c1, _ := m.Create("a", "e:1", "")
	if _, err := m.Create("b", "e:1", ""); err != nil {
		t.Fatalf("Create b: %v", err)
	}
	if err := m.Delete("a"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	c3, err := m.Create("c", "e:1", "")
	if err != nil {
		t.Fatalf("Create c: %v", err)
	}
	if c3.Address != c1.Address {
		t.Fatalf("deleted address %s not reused, got %s", c1.Address, c3.Address)
	}
	if err := m.Delete("ghost"); err == nil {
		t.Fatalf("deleting absent client must fail")
	}
}

func TestSubnetExhaustion(t *testing.T) {
	m, err := NewManager(netip.MustParsePrefix("10.10.1.0/30"), nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	// /30: 4 addresses — network, gateway (.1), broadcast; one usable client.
	if _, err := m.Create("only", "e:1", ""); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := m.Create("overflow", "e:1", ""); err == nil {
		t.Fatalf("exhausted subnet must fail")
	}
}

func TestListSorted(t *testing.T) {
	m := testManager(t)
	for _, n := range []string{"zeta", "alpha", "mid"} {
		if _, err := m.Create(n, "e:1", ""); err != nil {
			t.Fatalf("Create %s: %v", n, err)
		}
	}
	list := m.List()
	if len(list) != 3 || list[0].Name != "alpha" || list[1].Name != "mid" || list[2].Name != "zeta" {
		t.Fatalf("List = %+v", list)
	}
}

var testView = View{
	PublicKey:  "GWpubkey=",
	Proto:      pairing.ProtoWG,
	AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.10.0.0/24"), netip.MustParsePrefix("192.168.99.0/24")},
}

func TestRenderWGQuick(t *testing.T) {
	c := Client{Name: "phone", Address: "10.10.1.2/32", PrivateKey: "PRIV", Endpoint: "gw.example:51820"}
	out, err := Render(c, testView, FormatWG)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	for _, want := range []string{
		"[Interface]", "PrivateKey = PRIV", "Address = 10.10.1.2/32",
		"[Peer]", "PublicKey = GWpubkey=",
		"AllowedIPs = 10.10.0.0/24, 192.168.99.0/24",
		"Endpoint = gw.example:51820", "PersistentKeepalive = 25",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("wg config missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Jc =") {
		t.Fatalf("plain wg node must not emit AWG params:\n%s", out)
	}
}

func TestRenderWGQuickAWG(t *testing.T) {
	c := Client{Name: "phone", Address: "10.10.1.2/32", PrivateKey: "PRIV", Endpoint: "gw:51820"}
	v := testView
	v.Proto = pairing.ProtoAWG
	v.AWG = &pairing.AWGParams{Jc: 4, Jmin: 40, Jmax: 70, S1: 15, S2: 88, H1: "1", H2: "2", H3: "3", H4: "4"}
	out, err := Render(c, v, FormatWG)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	for _, want := range []string{"Jc = 4", "Jmin = 40", "Jmax = 70", "S1 = 15", "S2 = 88",
		"H1 = 1", "H2 = 2", "H3 = 3", "H4 = 4"} {
		if !strings.Contains(out, want) {
			t.Fatalf("awg config missing %q:\n%s", want, out)
		}
	}
}

func TestRenderMikroTik(t *testing.T) {
	c := Client{Name: "rb5009", Address: "10.10.1.2/32", PrivateKey: "PRIV", Endpoint: "gw.example:51820"}
	out, err := Render(c, testView, FormatMikroTik)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	for _, want := range []string{
		`/interface wireguard add name=mplink private-key="PRIV"`,
		"/ip address add address=10.10.1.2/32 interface=mplink",
		`endpoint-address=gw.example endpoint-port=51820`,
		"allowed-address=10.10.0.0/24, 192.168.99.0/24",
		"persistent-keepalive=25s",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("mikrotik config missing %q:\n%s", want, out)
		}
	}
}

func TestRenderUnknownFormat(t *testing.T) {
	if _, err := Render(Client{}, testView, "openvpn"); err == nil {
		t.Fatalf("unknown format must fail")
	}
}

func TestHostPort(t *testing.T) {
	for _, tt := range []struct{ in, host, port string }{
		{"1.2.3.4:51820", "1.2.3.4", "51820"},
		{"gw.example:9999", "gw.example", "9999"},
		{"[2001:db8::1]:51820", "2001:db8::1", "51820"},
	} {
		h, p := hostPort(tt.in)
		if h != tt.host || p != tt.port {
			t.Fatalf("hostPort(%q) = %q, %q; want %q, %q", tt.in, h, p, tt.host, tt.port)
		}
	}
}
