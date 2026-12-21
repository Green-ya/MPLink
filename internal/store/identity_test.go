package store

import "testing"

func TestGetOrCreateIdentity(t *testing.T) {
	db, err := Open(t.TempDir() + "/state.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	pub1, priv1, err := db.GetOrCreateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if pub1 == "" || priv1 == "" {
		t.Fatal("empty identity")
	}

	// Second call returns the same persisted identity.
	pub2, priv2, err := db.GetOrCreateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if pub1 != pub2 || priv1 != priv2 {
		t.Fatalf("identity changed: %q/%q vs %q/%q", pub1, priv1, pub2, priv2)
	}

	// Survives reopen.
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db2, err := Open(db.Path())
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	pub3, _, err := db2.GetOrCreateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if pub3 != pub1 {
		t.Fatalf("identity not persisted: %q vs %q", pub3, pub1)
	}
}
