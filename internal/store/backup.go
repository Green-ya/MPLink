package store

import (
	"encoding/json"
	"errors"
	"time"

	"go.etcd.io/bbolt"
)

// BackupVersion is the current wire version of a node backup document.
const BackupVersion = 1

// IdentityRecord holds the node's stable mesh identity keypair.
type IdentityRecord struct {
	PublicKey  string `json:"public_key"`
	PrivateKey string `json:"private_key"`
}

// Backup is a portable snapshot of a node's persistent state: its stable
// mesh identity, tunnel device definitions (keys, addresses, peers, AWG
// parameters) and native client registry.
type Backup struct {
	Version    int            `json:"version"`
	ExportedAt int64          `json:"exported_at"`
	Identity   IdentityRecord `json:"identity"`
	Devices    []DeviceRecord `json:"devices"`
	Clients    []ClientRecord `json:"clients"`
}

// CurrentBackup exports the persisted identity, devices and clients.
func (d *DB) CurrentBackup() (Backup, error) {
	pub, priv, ok, err := d.GetIdentity()
	if err != nil {
		return Backup{}, err
	}
	if !ok {
		return Backup{}, errors.New("store: no identity initialized")
	}
	devices, err := d.Devices()
	if err != nil {
		return Backup{}, err
	}
	clients, err := d.Clients()
	if err != nil {
		return Backup{}, err
	}
	if devices == nil {
		devices = []DeviceRecord{}
	}
	if clients == nil {
		clients = []ClientRecord{}
	}
	return Backup{
		Version:    BackupVersion,
		ExportedAt: time.Now().Unix(),
		Identity:   IdentityRecord{PublicKey: pub, PrivateKey: priv},
		Devices:    devices,
		Clients:    clients,
	}, nil
}

// ReplaceBackup atomically replaces the identity, device and client buckets
// with the snapshot in a single bbolt transaction.
func (d *DB) ReplaceBackup(b Backup) error {
	return d.db.Update(func(tx *bbolt.Tx) error {
		for _, name := range [][]byte{identityBucket, devicesBucket, clientsBucket} {
			if err := tx.DeleteBucket(name); err != nil && !errors.Is(err, bbolt.ErrBucketNotFound) {
				return err
			}
		}
		idb, err := tx.CreateBucket(identityBucket)
		if err != nil {
			return err
		}
		if err := idb.Put([]byte("pub"), []byte(b.Identity.PublicKey)); err != nil {
			return err
		}
		if err := idb.Put([]byte("priv"), []byte(b.Identity.PrivateKey)); err != nil {
			return err
		}
		devb, err := tx.CreateBucket(devicesBucket)
		if err != nil {
			return err
		}
		for _, rec := range b.Devices {
			data, err := json.Marshal(rec)
			if err != nil {
				return err
			}
			if err := devb.Put([]byte(rec.Name), data); err != nil {
				return err
			}
		}
		clib, err := tx.CreateBucket(clientsBucket)
		if err != nil {
			return err
		}
		for _, c := range b.Clients {
			data, err := json.Marshal(c)
			if err != nil {
				return err
			}
			if err := clib.Put([]byte(c.Name), data); err != nil {
				return err
			}
		}
		return nil
	})
}
