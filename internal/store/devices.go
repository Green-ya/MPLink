package store

import (
	"encoding/json"
	"sort"

	"go.etcd.io/bbolt"
)

// devicesBucket holds one JSON-encoded DeviceRecord per link device.
var devicesBucket = []byte("devices")

// DeviceRecord is a persisted tunnel device of the node (Sprint 7): every
// peer link gets its own device with its own protocol, so a node can talk
// WireGuard to one neighbor and AmneziaWG to another at the same time.
type DeviceRecord struct {
	Name       string `json:"name"`    // interface name, e.g. mpl1
	LinkID     string `json:"link_id"` // pairing link this device serves ("" for the primary and client devices)
	Proto      string `json:"proto"`   // wg or awg
	Address    string `json:"address"` // local tunnel address with mask (link devices: a /32 from the pool; client devices: none)
	ListenPort int    `json:"listen_port"`
	PublicKey  string `json:"public_key"`
	PrivateKey string `json:"private_key"`
	AWG        string `json:"awg,omitempty"` // JSON-encoded pairing.AWGParams when Proto is awg
	Primary    bool   `json:"primary"`       // the -proto startup device (identity IP, legacy pairing)
	// Peer is the remote end of the link (empty until the pairing completes).
	PeerPubKey   string `json:"peer_pub_key,omitempty"`
	PeerAddr     string `json:"peer_addr,omitempty"` // peer tunnel address with /32 mask
	PeerEndpoint string `json:"peer_endpoint,omitempty"`
	PeerNodeID   string `json:"peer_node_id,omitempty"`
	PeerName     string `json:"peer_name,omitempty"`
	CreatedAt    int64  `json:"created_at"`
}

// PutDevice creates or replaces a device record.
func (d *DB) PutDevice(rec DeviceRecord) error {
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return d.db.Update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(devicesBucket)
		if err != nil {
			return err
		}
		return b.Put([]byte(rec.Name), data)
	})
}

// Devices lists all stored devices, ordered by name (bbolt key order).
func (d *DB) Devices() ([]DeviceRecord, error) {
	var out []DeviceRecord
	err := d.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(devicesBucket)
		if b == nil {
			return nil
		}
		return b.ForEach(func(_, v []byte) error {
			var rec DeviceRecord
			if err := json.Unmarshal(v, &rec); err != nil {
				return err
			}
			out = append(out, rec)
			return nil
		})
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, err
}

// DeviceByLink returns the device serving the given pairing link ID.
func (d *DB) DeviceByLink(linkID string) (DeviceRecord, bool, error) {
	devs, err := d.Devices()
	if err != nil {
		return DeviceRecord{}, false, err
	}
	for _, rec := range devs {
		if rec.LinkID == linkID {
			return rec, true, nil
		}
	}
	return DeviceRecord{}, false, nil
}

// DeleteDevice removes a device record.
func (d *DB) DeleteDevice(name string) error {
	return d.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(devicesBucket)
		if b == nil {
			return nil
		}
		return b.Delete([]byte(name))
	})
}
