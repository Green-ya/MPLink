package store

import (
	"errors"

	"github.com/advanced-wg/awgctrl-go/wgtypes"
	"go.etcd.io/bbolt"
)

// identityBucket holds the node's stable identity keypair.
var identityBucket = []byte("identity")

// GetOrCreateIdentity returns the node's stable identity keypair, generating
// and persisting it on first use. The identity public key is the node ID the
// mesh routes by; it is independent of per-link tunnel device keys, so links
// can be added, removed and re-created without changing the node's identity.
func (d *DB) GetOrCreateIdentity() (pub, priv string, err error) {
	err = d.db.Update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(identityBucket)
		if err != nil {
			return err
		}
		if v := b.Get([]byte("pub")); v != nil {
			pub = string(v)
			priv = string(b.Get([]byte("priv")))
			return nil
		}
		key, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			return err
		}
		priv = key.String()
		pub = key.PublicKey().String()
		if err := b.Put([]byte("priv"), []byte(priv)); err != nil {
			return err
		}
		return b.Put([]byte("pub"), []byte(pub))
	})
	if err != nil {
		return "", "", err
	}
	if pub == "" || priv == "" {
		return "", "", errors.New("store: corrupt identity record")
	}
	return pub, priv, nil
}

// GetIdentity returns the stored identity keypair without creating one.
// ok is false when no identity has been persisted yet.
func (d *DB) GetIdentity() (pub, priv string, ok bool, err error) {
	err = d.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(identityBucket)
		if b == nil || b.Get([]byte("pub")) == nil {
			return nil
		}
		pub = string(b.Get([]byte("pub")))
		priv = string(b.Get([]byte("priv")))
		ok = true
		return nil
	})
	if err == nil && ok && (pub == "" || priv == "") {
		err = errors.New("store: corrupt identity record")
	}
	return pub, priv, ok, err
}
