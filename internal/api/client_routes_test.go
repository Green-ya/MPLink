package api

import (
	"net/http"
	"strings"
	"testing"

	"mplink/internal/clients"
)

func TestClientCustomRoutes(t *testing.T) {
	s := newTestServer(&mockDriver{})
	s.SetClients(newTestClientsManager(t), testClientView)

	// Default client keeps the node's automatic AllowedIPs.
	rec := doRequest(t, s, http.MethodPost, "/api/clients",
		`{"name":"auto","endpoint":"gw.example:51820"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("auto create: %d %s", rec.Code, rec.Body)
	}
	rec = doRequest(t, s, http.MethodGet, "/api/clients/auto/config?format=wg", "")
	if !strings.Contains(rec.Body.String(), "AllowedIPs = 10.10.0.0/24\n") {
		t.Fatalf("auto config AllowedIPs = %q", rec.Body.String())
	}

	// Custom routes are normalized (masked, deduplicated) and rendered.
	rec = doRequest(t, s, http.MethodPost, "/api/clients",
		`{"name":"steered","endpoint":"gw.example:51820","routes":["10.50.0.0/16","10.50.0.1/16","203.0.113.0/24"]}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("custom create: %d %s", rec.Code, rec.Body)
	}
	c := decodeBody[clients.Client](t, rec)
	if len(c.Routes) != 2 || c.Routes[0] != "10.50.0.0/16" || c.Routes[1] != "203.0.113.0/24" {
		t.Fatalf("stored routes = %v", c.Routes)
	}
	for _, format := range []string{"wg", "mikrotik"} {
		rec = doRequest(t, s, http.MethodGet, "/api/clients/steered/config?format="+format, "")
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "10.50.0.0/16, 203.0.113.0/24") {
			t.Fatalf("%s config with custom routes: %d %s", format, rec.Code, rec.Body)
		}
	}

	// Listed in GET /api/clients without the private key.
	rec = doRequest(t, s, http.MethodGet, "/api/clients", "")
	list := decodeBody[map[string][]clients.Client](t, rec)
	found := false
	for _, item := range list["clients"] {
		if item.Name == "steered" {
			found = true
			if len(item.Routes) != 2 || item.PrivateKey != "" {
				t.Fatalf("listed custom client = %+v", item)
			}
		}
	}
	if !found {
		t.Fatal("steered client missing from list")
	}

	// Invalid CIDR is rejected.
	rec = doRequest(t, s, http.MethodPost, "/api/clients",
		`{"name":"bad","endpoint":"gw.example:51820","routes":["10.0.0.0/33"]}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid route: %d %s", rec.Code, rec.Body)
	}
}
