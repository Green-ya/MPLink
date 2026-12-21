package main

import (
	"reflect"
	"testing"
)

const awgConfig = `# MPLink native client (awg)
[Interface]
PrivateKey = uBmDQn2R6b9mL0q6q0h3z0q0h3z0q0h3z0q0h3z0q0h3z0=
Address = 10.10.1.2/32
Jc = 4
Jmin = 40
Jmax = 70
S1 = 15
S2 = 20
H1 = 123456789
H2 = 234567891
H3 = 345678912
H4 = 456789123

[Peer]
PublicKey = aBmDQn2R6b9mL0q6q0h3z0q0h3z0q0h3z0q0h3z0q0h3z0=
AllowedIPs = 10.10.0.0/24, 192.168.99.0/24
Endpoint = mplink-stage-entry:51821
PersistentKeepalive = 25
`

func TestParseConfigAWG(t *testing.T) {
	cc, err := parseConfig(awgConfig)
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if cc.privateKey == "" || cc.peerKey == "" {
		t.Fatal("keys not parsed")
	}
	if cc.address != "10.10.1.2/32" {
		t.Errorf("address = %q", cc.address)
	}
	if cc.endpoint != "mplink-stage-entry:51821" {
		t.Errorf("endpoint = %q", cc.endpoint)
	}
	wantIPs := []string{"10.10.0.0/24", "192.168.99.0/24"}
	if !reflect.DeepEqual(cc.allowedIPs, wantIPs) {
		t.Errorf("allowedIPs = %v, want %v", cc.allowedIPs, wantIPs)
	}
	if cc.keepalive != 25 {
		t.Errorf("keepalive = %d", cc.keepalive)
	}
	for k, want := range map[string]int{"jc": 4, "jmin": 40, "jmax": 70, "s1": 15, "s2": 20} {
		if got := cc.awgInts[k]; got != want {
			t.Errorf("awg %s = %d, want %d", k, got, want)
		}
	}
	for k, want := range map[string]string{"h1": "123456789", "h2": "234567891", "h3": "345678912", "h4": "456789123"} {
		if got := cc.awgHeaders[k]; got != want {
			t.Errorf("awg %s = %q, want %q", k, got, want)
		}
	}
	if protoName(cc) != "awg" {
		t.Error("protoName: expected awg")
	}
}

func TestParseConfigWG(t *testing.T) {
	cc, err := parseConfig("[Interface]\nPrivateKey = k\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = p\nAllowedIPs = 10.0.0.0/24\nEndpoint = e:1\n")
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if protoName(cc) != "wg" {
		t.Error("protoName: expected wg")
	}
	if len(cc.awgInts) != 0 || len(cc.awgHeaders) != 0 {
		t.Error("wg config must not carry AWG fields")
	}
}

func TestParseConfigIncomplete(t *testing.T) {
	if _, err := parseConfig("[Interface]\nPrivateKey = k\n"); err == nil {
		t.Fatal("expected an error for an incomplete config")
	}
}
