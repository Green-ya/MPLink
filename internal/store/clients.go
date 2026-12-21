package store

import (
	"encoding/json"
	"fmt"

	"go.etcd.io/bbolt"
)

// clientsBucket holds one JSON-encoded ClientRecord per client name.
var clientsBucket = []byte("clients")

// ClientRecord is a persisted native client of the node (Sprint 6): a
// third-party endpoint (MikroTik, wg-quick, Amnezia app) with a static
// tunnel address, not a mesh member.
type ClientRecord struct {
	Name       string `json:"name"`
	Address    string `json:"address"` // tunnel IP with /32 mask
	PublicKey  string `json:"public_key"`
	PrivateKey string `json:"private_key"`
	Endpoint   string `json:"endpoint"` // gateway endpoint shown in the client config
	// Device is the interface name of the tunnel device carrying the
	// client peer; empty means the primary device (legacy records).
	Device string `json:"device,omitempty"`
	// Routes optionally overrides the rendered config's AllowedIPs with an
	// explicit CIDR set; empty means the node's automatic route set.
	Routes    []string `json:"routes,omitempty"`
	CreatedAt int64    `json:"created_at"`
}

// PutClient creates or replaces a client record.
func (d *DB) PutClient(c ClientRecord) error {
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return d.db.Update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(clientsBucket)
		if err != nil {
			return err
		}
		return b.Put([]byte(c.Name), data)
	})
}

// Clients lists all stored clients, ordered by name (bbolt key order).
func (d *DB) Clients() ([]ClientRecord, error) {
	var out []ClientRecord
	err := d.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(clientsBucket)
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			var c ClientRecord
			if err := json.Unmarshal(v, &c); err != nil {
				return fmt.Errorf("decode client %q: %w", k, err)
			}
			out = append(out, c)
			return nil
		})
	})
	return out, err
}

// DeleteClient removes the record; deleting an absent client is not an error.
func (d *DB) DeleteClient(name string) error {
	return d.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(clientsBucket)
		if b == nil {
			return nil
		}
		return b.Delete([]byte(name))
	})
}
