package pairing

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// testPubKey is a valid base64-encoded 32-byte WireGuard public key.
var testPubKey = base64.StdEncoding.EncodeToString(make([]byte, 32))

func validWGToken() Token {
	return Token{
		Version:  Version,
		Name:     "node-a",
		PubKey:   testPubKey,
		Endpoint: "203.0.113.10:51820",
		Address:  "10.0.0.2/32",
		Proto:    ProtoWG,
		IssuedAt: time.Now().Unix(),
	}
}

func validAWGParams() *AWGParams {
	return &AWGParams{
		Jc: 3, Jmin: 40, Jmax: 70, S1: 15, S2: 20,
		H1: "123456789", H2: "987654321", H3: "111111111-111111999", H4: "222222222",
	}
}

func TestEncodeDecodeRoundtrip(t *testing.T) {
	t.Run("wg", func(t *testing.T) {
		tok := validWGToken()
		s, err := Encode(tok)
		if err != nil {
			t.Fatalf("Encode: %v", err)
		}
		if !strings.HasPrefix(s, TokenPrefix) {
			t.Fatalf("token %q missing prefix %q", s, TokenPrefix)
		}
		got, err := Decode(s)
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}
		if got != tok {
			t.Fatalf("roundtrip mismatch:\n got %+v\nwant %+v", got, tok)
		}
	})

	t.Run("awg", func(t *testing.T) {
		tok := validWGToken()
		tok.Proto = ProtoAWG
		tok.AWG = validAWGParams()
		s, err := Encode(tok)
		if err != nil {
			t.Fatalf("Encode: %v", err)
		}
		got, err := Decode(s)
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}
		if got.Version != tok.Version || got.Name != tok.Name ||
			got.PubKey != tok.PubKey || got.Endpoint != tok.Endpoint ||
			got.Address != tok.Address || got.Proto != tok.Proto ||
			got.IssuedAt != tok.IssuedAt {
			t.Fatalf("roundtrip mismatch:\n got %+v\nwant %+v", got, tok)
		}
		if *got.AWG != *tok.AWG {
			t.Fatalf("awg params mismatch:\n got %+v\nwant %+v", got.AWG, tok.AWG)
		}
	})

	t.Run("deterministic", func(t *testing.T) {
		tok := validWGToken()
		a, err := Encode(tok)
		if err != nil {
			t.Fatal(err)
		}
		b, err := Encode(tok)
		if err != nil {
			t.Fatal(err)
		}
		if a != b {
			t.Fatalf("same token encoded differently: %q vs %q", a, b)
		}
	})
}

func TestJSONFieldMapping(t *testing.T) {
	// The wire format is fixed by the spec: {v,n,pub,ep,addr,proto,awg,ts}.
	payload := `{"v":1,"n":"n1","pub":"` + testPubKey + `","ep":"10.1.2.3:51820",` +
		`"addr":"10.9.9.2/32","proto":"wg","ts":1700000000}`
	s := TokenPrefix + base64.RawURLEncoding.EncodeToString([]byte(payload))
	tok, err := Decode(s)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if tok.Version != 1 || tok.Name != "n1" || tok.PubKey != testPubKey ||
		tok.Endpoint != "10.1.2.3:51820" || tok.Address != "10.9.9.2/32" ||
		tok.Proto != ProtoWG || tok.IssuedAt != 1700000000 {
		t.Fatalf("unexpected mapping: %+v", tok)
	}
	if tok.AWG != nil {
		t.Fatalf("awg must be omitted for proto=wg, got %+v", tok.AWG)
	}
}

func TestDecodeFormatErrors(t *testing.T) {
	valid, err := Encode(validWGToken())
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"empty":        "",
		"wrong prefix": strings.Replace(valid, TokenPrefix, "BAD1-", 1),
		"no prefix":    strings.TrimPrefix(valid, TokenPrefix),
		"bad base64":   TokenPrefix + "!!!not-base64!!!",
		"not json":     TokenPrefix + base64.RawURLEncoding.EncodeToString([]byte("{nope")),
		"json array":   TokenPrefix + base64.RawURLEncoding.EncodeToString([]byte("[]")),
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Decode(in); err == nil {
				t.Fatalf("Decode(%q) succeeded, want error", in)
			}
		})
	}
}

func TestValidate(t *testing.T) {
	mutate := func(f func(*Token)) Token {
		tok := validWGToken()
		f(&tok)
		return tok
	}
	awg := func(tok *Token) {
		tok.Proto = ProtoAWG
		tok.AWG = validAWGParams()
	}

	cases := map[string]Token{
		"version zero":     mutate(func(t *Token) { t.Version = 0 }),
		"version two":      mutate(func(t *Token) { t.Version = 2 }),
		"empty name":       mutate(func(t *Token) { t.Name = "" }),
		"long name":        mutate(func(t *Token) { t.Name = strings.Repeat("x", maxNameLen+1) }),
		"pub bad base64":   mutate(func(t *Token) { t.PubKey = "!!" }),
		"pub short":        mutate(func(t *Token) { t.PubKey = base64.StdEncoding.EncodeToString([]byte("short")) }),
		"ep no port":       mutate(func(t *Token) { t.Endpoint = "203.0.113.10" }),
		"ep empty host":    mutate(func(t *Token) { t.Endpoint = ":51820" }),
		"ep port zero":     mutate(func(t *Token) { t.Endpoint = "203.0.113.10:0" }),
		"ep port too big":  mutate(func(t *Token) { t.Endpoint = "203.0.113.10:65536" }),
		"ep port not num":  mutate(func(t *Token) { t.Endpoint = "203.0.113.10:http" }),
		"addr not cidr":    mutate(func(t *Token) { t.Address = "10.0.0.2" }),
		"addr garbage":     mutate(func(t *Token) { t.Address = "banana/32" }),
		"proto unknown":    mutate(func(t *Token) { t.Proto = "openvpn" }),
		"proto empty":      mutate(func(t *Token) { t.Proto = "" }),
		"wg with awg":      mutate(func(t *Token) { t.AWG = validAWGParams() }),
		"awg missing":      mutate(func(t *Token) { t.Proto = ProtoAWG }),
		"ts zero":          mutate(func(t *Token) { t.IssuedAt = 0 }),
		"ts negative":      mutate(func(t *Token) { t.IssuedAt = -5 }),
		"awg jc too big":   mutate(func(t *Token) { awg(t); t.AWG.Jc = maxJunkCount + 1 }),
		"awg jc negative":  mutate(func(t *Token) { awg(t); t.AWG.Jc = -1 }),
		"awg jmin too big": mutate(func(t *Token) { awg(t); t.AWG.Jmin = maxJunkSize + 1 }),
		"awg jmin > jmax":  mutate(func(t *Token) { awg(t); t.AWG.Jmin = 100; t.AWG.Jmax = 50 }),
		"awg s1 too big":   mutate(func(t *Token) { awg(t); t.AWG.S1 = maxMessageSize - messageInitiationSize + 1 }),
		"awg s2 negative":  mutate(func(t *Token) { awg(t); t.AWG.S2 = -1 }),
		"awg h1 empty":     mutate(func(t *Token) { awg(t); t.AWG.H1 = "" }),
		"awg h2 bad range": mutate(func(t *Token) { awg(t); t.AWG.H2 = "200-100" }),
		"awg h3 not num":   mutate(func(t *Token) { awg(t); t.AWG.H3 = "abc" }),
		"awg h overlap":    mutate(func(t *Token) { awg(t); t.AWG.H4 = t.AWG.H1 }),
		"awg h4 huge":      mutate(func(t *Token) { awg(t); t.AWG.H4 = "4294967296" }),
	}
	for name, tok := range cases {
		t.Run(name, func(t *testing.T) {
			if err := tok.Validate(); err == nil {
				t.Fatalf("Validate(%+v) succeeded, want error", tok)
			}
			if _, err := Encode(tok); err == nil {
				t.Fatal("Encode of invalid token succeeded, want error")
			}
		})
	}
}

func TestValidateAccepted(t *testing.T) {
	cases := map[string]Token{
		"wg minimal": validWGToken(),
		"wg ipv6 endpoint": func() Token {
			tok := validWGToken()
			tok.Endpoint = "[2001:db8::1]:51820"
			return tok
		}(),
		"wg hostname endpoint": func() Token {
			tok := validWGToken()
			tok.Endpoint = "vpn.example.com:51820"
			return tok
		}(),
		"awg full": func() Token {
			tok := validWGToken()
			tok.Proto = ProtoAWG
			tok.AWG = validAWGParams()
			return tok
		}(),
		"awg jmax zero disables junk": func() Token {
			tok := validWGToken()
			tok.Proto = ProtoAWG
			tok.AWG = validAWGParams()
			tok.AWG.Jmin, tok.AWG.Jmax = 0, 0
			return tok
		}(),
		"awg h single values": func() Token {
			tok := validWGToken()
			tok.Proto = ProtoAWG
			tok.AWG = validAWGParams()
			tok.AWG.H1, tok.AWG.H2, tok.AWG.H3, tok.AWG.H4 = "1", "2", "3", "4"
			return tok
		}(),
	}
	for name, tok := range cases {
		t.Run(name, func(t *testing.T) {
			if err := tok.Validate(); err != nil {
				t.Fatalf("Validate: %v", err)
			}
			s, err := Encode(tok)
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}
			if _, err := Decode(s); err != nil {
				t.Fatalf("Decode: %v", err)
			}
		})
	}
}

// TestDecodeRejectsMutatedFields ensures Decode runs full validation, not
// just JSON parsing.
func TestDecodeRejectsMutatedFields(t *testing.T) {
	payload, err := json.Marshal(map[string]any{
		"v": 1, "n": "n1", "pub": testPubKey, "ep": "10.1.2.3:51820",
		"addr": "10.9.9.2/32", "proto": "awg", "ts": 1700000000,
	})
	if err != nil {
		t.Fatal(err)
	}
	s := TokenPrefix + base64.RawURLEncoding.EncodeToString(payload)
	if _, err := Decode(s); err == nil {
		t.Fatal("Decode of proto=awg without awg params succeeded, want error")
	}
}
