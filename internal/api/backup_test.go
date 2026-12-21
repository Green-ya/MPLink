package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"mplink/internal/clients"
	"mplink/internal/node"
	"mplink/internal/pairing"
	"mplink/internal/store"
)

type stubClientRouter struct {
	ensured []string
	removed []string
}

func (r *stubClientRouter) EnsureRoute(dev string, p netip.Prefix) error {
	r.ensured = append(r.ensured, dev+"|"+p.String())
	return nil
}

func (r *stubClientRouter) RemoveRoute(dev string, p netip.Prefix) error {
	r.removed = append(r.removed, dev+"|"+p.String())
	return nil
}

func backupTestManager(t *testing.T) (*store.DB, *node.Manager) {
	t.Helper()
	db, err := store.Open(t.TempDir() + "/state.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	pub, _, err := db.GetOrCreateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	m := node.NewManager(db, netip.MustParsePrefix("10.200.0.0/24"), 51820, pub)
	m.SetReviveForTest(func(rec store.DeviceRecord) (*node.Device, error) {
		return &node.Device{DeviceRecord: rec, Driver: &linkStubDriver{mockDriver{pubkey: rec.PublicKey}}}, nil
	})
	return db, m
}

func TestBackupExportRestoreRoundTrip(t *testing.T) {
	// Source node: primary wg + awg link on a custom port + client device + client.
	dbA, linksA := backupTestManager(t)
	primaryA, err := linksA.EnsurePrimary("wg0", pairing.ProtoWG, 51820, "10.10.0.1/24", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := linksA.CreateLink(pairing.ProtoAWG, "link-1", &pairing.AWGParams{}, 52901); err != nil {
		t.Fatal(err)
	}
	cliDev, err := linksA.EnsureClientDevice(pairing.ProtoAWG, &pairing.AWGParams{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	mgrA, err := clients.NewManager(netip.MustParsePrefix("10.10.1.0/24"), dbA)
	if err != nil {
		t.Fatal(err)
	}
	wantClient, err := mgrA.Create("phone", "gw.example:51822", cliDev.Name)
	if err != nil {
		t.Fatal(err)
	}

	srvA := newTestServer(&primaryA.Driver.(*linkStubDriver).mockDriver)
	srvA.driver = primaryA.Driver
	srvA.SetLinks(linksA)
	srvA.SetClients(mgrA, clients.View{})
	srvA.SetBackup(dbA, nil)
	srvA.SetAuthToken("secret")

	// Export requires auth and is never cached.
	if rec := doRequest(t, srvA, http.MethodGet, "/api/backup", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated export: %d, want 401", rec.Code)
	}
	rec := doAuthRequest(srvA, http.MethodGet, "/api/backup", "", "secret")
	if rec.Code != http.StatusOK {
		t.Fatalf("export: %d %s", rec.Code, rec.Body)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", cc)
	}
	exported := decodeBody[store.Backup](t, rec)
	if exported.Version != store.BackupVersion || len(exported.Devices) != 3 || len(exported.Clients) != 1 {
		t.Fatalf("unexpected export: %+v", exported)
	}
	raw, _ := json.Marshal(exported)

	// Fresh target node with a different auto-generated identity.
	dbB, linksB := backupTestManager(t)
	primaryB, err := linksB.EnsurePrimary("wg0", pairing.ProtoWG, 51820, "10.10.0.1/24", nil)
	if err != nil {
		t.Fatal(err)
	}
	mgrB, err := clients.NewManager(netip.MustParsePrefix("10.10.1.0/24"), dbB)
	if err != nil {
		t.Fatal(err)
	}
	router := &stubClientRouter{}
	hookCalls := 0
	srvB := newTestServer(&primaryB.Driver.(*linkStubDriver).mockDriver)
	srvB.driver = primaryB.Driver
	srvB.SetLinks(linksB)
	srvB.SetClients(mgrB, clients.View{})
	srvB.SetClientRouter(router)
	srvB.SetBackup(dbB, func() {
		hookCalls++
		// Mirrors cmd/node restoreClients: reinstall host routes for
		// clients bound to non-primary devices.
		for _, c := range mgrB.List() {
			if c.Device != "" {
				if dev, ok := linksB.Get(c.Device); ok {
					_ = router.EnsureRoute(dev.Name, c.Prefix())
				}
			}
		}
	})
	srvB.SetAuthToken("secret")

	rec = doAuthRequest(srvB, http.MethodPost, "/api/backup", string(raw), "secret")
	if rec.Code != http.StatusOK {
		t.Fatalf("restore: %d %s", rec.Code, rec.Body)
	}
	resp := decodeBody[restoreResponse](t, rec)
	if !resp.OK || !resp.IdentityChanged || resp.Devices != 3 || resp.Clients != 1 {
		t.Fatalf("restore response = %+v", resp)
	}
	if hookCalls != 1 {
		t.Fatalf("afterRestore called %d times, want 1", hookCalls)
	}
	pubB, _, _, err := dbB.GetIdentity()
	if err != nil || pubB != exported.Identity.PublicKey {
		t.Fatalf("restored identity = %q, want %q (err %v)", pubB, exported.Identity.PublicKey, err)
	}
	if srvB.info.NodeID != exported.Identity.PublicKey || srvB.driver.PublicKey() != primaryA.PublicKey {
		t.Fatalf("server identity/driver not updated: nodeID=%q driver=%q", srvB.info.NodeID, srvB.driver.PublicKey())
	}
	if dev, ok := linksB.Get(cliDev.Name); !ok || dev.ListenPort != cliDev.ListenPort {
		t.Fatalf("client device %s not restored: %+v", cliDev.Name, dev)
	}
	if len(router.ensured) != 1 || router.ensured[0] != cliDev.Name+"|"+wantClient.Address {
		t.Fatalf("client route ensured = %v", router.ensured)
	}

	// Re-export from B must match A's identity, devices and clients.
	reexported := decodeBody[store.Backup](t, doAuthRequest(srvB, http.MethodGet, "/api/backup", "", "secret"))
	if reexported.Identity != exported.Identity ||
		len(reexported.Devices) != len(exported.Devices) ||
		len(reexported.Clients) != len(exported.Clients) {
		t.Fatalf("re-export mismatch: %+v vs %+v", reexported, exported)
	}
	for i := range exported.Devices {
		if reexported.Devices[i] != exported.Devices[i] {
			t.Fatalf("device %d mismatch: %+v vs %+v", i, reexported.Devices[i], exported.Devices[i])
		}
	}

	// Restoring over an existing state needs force=1.
	if rec := doAuthRequest(srvB, http.MethodPost, "/api/backup", string(raw), "secret"); rec.Code != http.StatusConflict {
		t.Fatalf("overwrite without force: %d, want 409", rec.Code)
	}
	rec = doAuthRequest(srvB, http.MethodPost, "/api/backup?force=1", string(raw), "secret")
	if rec.Code != http.StatusOK {
		t.Fatalf("force restore: %d %s", rec.Code, rec.Body)
	}
	if resp := decodeBody[restoreResponse](t, rec); resp.IdentityChanged {
		t.Fatal("identity_changed must be false on identical re-restore")
	}
}

func TestBackupRestoreValidation(t *testing.T) {
	db, links := backupTestManager(t)
	primary, err := links.EnsurePrimary("wg0", pairing.ProtoWG, 51820, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := newTestServer(&primary.Driver.(*linkStubDriver).mockDriver)
	srv.driver = primary.Driver
	srv.SetLinks(links)
	srv.SetBackup(db, nil)
	valid := decodeBody[store.Backup](t, doRequest(t, srv, http.MethodGet, "/api/backup", ""))

	t.Run("version", func(t *testing.T) {
		b := valid
		b.Version = 99
		if rec := doRequest(t, srv, http.MethodPost, "/api/backup", mustJSON(t, b)); rec.Code != http.StatusBadRequest {
			t.Fatalf("got %d, want 400", rec.Code)
		}
	})
	t.Run("tampered identity", func(t *testing.T) {
		b := valid
		b.Identity.PublicKey = testPubKey
		if rec := doRequest(t, srv, http.MethodPost, "/api/backup", mustJSON(t, b)); rec.Code != http.StatusBadRequest {
			t.Fatalf("got %d, want 400", rec.Code)
		}
	})
	t.Run("duplicate port", func(t *testing.T) {
		b := valid
		extra := b.Devices[0]
		extra.Name, extra.Primary = "mpl1", false
		b.Devices = append(append([]store.DeviceRecord{}, b.Devices...), extra)
		if rec := doRequest(t, srv, http.MethodPost, "/api/backup", mustJSON(t, b)); rec.Code != http.StatusBadRequest {
			t.Fatalf("got %d, want 400", rec.Code)
		}
	})
	t.Run("clients without subnet", func(t *testing.T) {
		b := valid
		b.Clients = []store.ClientRecord{validClient(t, "10.10.1.2/32", "")}
		if rec := doRequest(t, srv, http.MethodPost, "/api/backup", mustJSON(t, b)); rec.Code != http.StatusBadRequest {
			t.Fatalf("got %d, want 400", rec.Code)
		}
	})
	t.Run("unknown client device", func(t *testing.T) {
		mgr, err := clients.NewManager(netip.MustParsePrefix("10.10.1.0/24"), nil)
		if err != nil {
			t.Fatal(err)
		}
		srv.SetClients(mgr, clients.View{})
		defer func() { srv.clients = nil }()
		b := valid
		b.Clients = []store.ClientRecord{validClient(t, "10.10.1.2/32", "mpl9")}
		if rec := doRequest(t, srv, http.MethodPost, "/api/backup", mustJSON(t, b)); rec.Code != http.StatusBadRequest {
			t.Fatalf("got %d, want 400", rec.Code)
		}
	})
}

func validClient(t *testing.T, addr, dev string) store.ClientRecord {
	t.Helper()
	m, err := clients.NewManager(netip.MustParsePrefix("10.10.1.0/24"), nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := m.Create("laptop", "gw:51820", dev)
	if err != nil {
		t.Fatal(err)
	}
	r := store.ClientRecord(c)
	r.Address = addr
	return r
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func doAuthRequest(h http.Handler, method, path, body, token string) *httptest.ResponseRecorder {
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, path, nil)
	} else {
		r = httptest.NewRequest(method, path, strings.NewReader(body))
	}
	r.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}
