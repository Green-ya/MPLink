// Package store provides persistence for mesh node state via bbolt.
package store

import (
	"fmt"
	"os"
	"path/filepath"

	"go.etcd.io/bbolt"
)

// DB wraps a bbolt database handle.
type DB struct {
	path string
	db   *bbolt.DB
}

// Open opens (creating if needed, along with its parent directory) the bbolt
// database at path.
func Open(path string) (*DB, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("store: create state directory: %w", err)
	}
	db, err := bbolt.Open(path, 0o600, nil)
	if err != nil {
		return nil, err
	}
	return &DB{path: path, db: db}, nil
}

// Path returns the filesystem path of the database.
func (d *DB) Path() string { return d.path }

// Close releases the underlying database.
func (d *DB) Close() error { return d.db.Close() }
