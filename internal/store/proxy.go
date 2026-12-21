package store

import (
	"encoding/json"

	"go.etcd.io/bbolt"

	"mplink/internal/proxy"
)

var proxyBucket = []byte("proxy")

// PutProxy persists the exit-proxy configuration.
func (d *DB) PutProxy(cfg proxy.Config) error {
	data, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return d.db.Update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(proxyBucket)
		if err != nil {
			return err
		}
		return b.Put([]byte("config"), data)
	})
}

// Proxy returns the persisted exit-proxy configuration, if one was saved.
func (d *DB) Proxy() (proxy.Config, bool, error) {
	var cfg proxy.Config
	found := false
	err := d.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(proxyBucket)
		if b == nil {
			return nil
		}
		v := b.Get([]byte("config"))
		if v == nil {
			return nil
		}
		found = true
		return json.Unmarshal(v, &cfg)
	})
	return cfg, found, err
}
