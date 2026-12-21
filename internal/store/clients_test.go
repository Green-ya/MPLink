package store

import (
	"path/filepath"
	"testing"
)

func TestClientsCRUD(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer db.Close()

	// Empty store lists nothing.
	got, err := db.Clients()
	if err != nil {
		t.Fatalf("Clients: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("empty store: got %d clients", len(got))
	}

	a := ClientRecord{Name: "laptop", Address: "10.10.1.2/32", PublicKey: "pubA",
		PrivateKey: "privA", Endpoint: "gw.example:51820", CreatedAt: 1}
	b := ClientRecord{Name: "mikrotik", Address: "10.10.1.3/32", PublicKey: "pubB",
		PrivateKey: "privB", Endpoint: "gw.example:51820", CreatedAt: 2}
	for _, c := range []ClientRecord{a, b} {
		if err := db.PutClient(c); err != nil {
			t.Fatalf("PutClient %s: %v", c.Name, err)
		}
	}

	got, err = db.Clients()
	if err != nil {
		t.Fatalf("Clients: %v", err)
	}
	if len(got) != 2 || got[0].Name != "laptop" || got[1].Name != "mikrotik" {
		t.Fatalf("Clients = %+v", got)
	}
	if got[0].PrivateKey != "privA" || got[0].Address != "10.10.1.2/32" {
		t.Fatalf("record = %+v", got[0])
	}

	// Put replaces by name.
	a.Endpoint = "other:51820"
	if err := db.PutClient(a); err != nil {
		t.Fatalf("PutClient replace: %v", err)
	}
	got, _ = db.Clients()
	if len(got) != 2 || got[0].Endpoint != "other:51820" {
		t.Fatalf("after replace: %+v", got)
	}

	if err := db.DeleteClient("laptop"); err != nil {
		t.Fatalf("DeleteClient: %v", err)
	}
	if err := db.DeleteClient("ghost"); err != nil {
		t.Fatalf("delete absent must not fail: %v", err)
	}
	got, _ = db.Clients()
	if len(got) != 1 || got[0].Name != "mikrotik" {
		t.Fatalf("after delete: %+v", got)
	}
}

func TestClientsPersistAcrossReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	db, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := db.PutClient(ClientRecord{Name: "phone", Address: "10.10.1.4/32"}); err != nil {
		t.Fatalf("PutClient: %v", err)
	}
	db.Close()

	db2, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer db2.Close()
	got, err := db2.Clients()
	if err != nil {
		t.Fatalf("Clients: %v", err)
	}
	if len(got) != 1 || got[0].Name != "phone" {
		t.Fatalf("persisted clients = %+v", got)
	}
}
