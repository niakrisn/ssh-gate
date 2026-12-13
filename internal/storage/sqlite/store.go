// Package sqlite stores the public PKI registry and the original operation results.
package sqlite

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	_ "embed"
	"errors"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	_ "modernc.org/sqlite"

	"ssh-gate/internal/pki"
)

//go:embed schema.sql
var schema string

type Store struct {
	db *sql.DB
}

func Open(path string) (*Store, error) {
	return open(path, true)
}

// OpenExisting never creates a replacement for a missing registry.
func OpenExisting(path string) (*Store, error) {
	return open(path, false)
}

func open(path string, allowCreate bool) (*Store, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	// Only initialize files that we created. SQLite would otherwise accept
	// a truncated registry as a brand new, empty database.
	create := false
	if allowCreate {
		f, err := os.OpenFile(abs, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if err == nil {
			if err := f.Close(); err != nil {
				return nil, err
			}
			create = true
		} else if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	if !create {
		info, err := os.Lstat(abs)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || info.Size() == 0 {
			return nil, errors.New("invalid PKI database file")
		}
	}

	// BEGIN IMMEDIATE serializes generation checks across independent handles.
	// Use URI escaping so a '?' in a path cannot override connection settings.
	u := url.URL{Scheme: "file", Path: abs, RawQuery: "mode=rw&_busy_timeout=5000&_foreign_keys=on&_synchronous=FULL&_txlock=immediate"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	if err := initialize(db, create); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

func initialize(db *sql.DB, create bool) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if create {
		if _, err := tx.Exec(schema); err != nil {
			return err
		}
	} else if err := checkRegistry(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func checkRegistry(tx *sql.Tx) error {
	var ok bool
	err := tx.QueryRow(`SELECT application_id = 0x5347504b AND user_version = 1
			FROM pragma_application_id, pragma_user_version`).Scan(&ok)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("unrecognized PKI database schema")
	}
	var status string
	if err := tx.QueryRow("PRAGMA integrity_check").Scan(&status); err != nil {
		return err
	}
	if status != "ok" {
		return errors.New("damaged PKI database")
	}
	// A stale pointer could restore a revoked certificate on restart.
	err = tx.QueryRow(`SELECT NOT EXISTS (SELECT 1 FROM pragma_foreign_key_check)
			AND NOT EXISTS (
				SELECT 1 FROM devices d LEFT JOIN operations o USING (provider, username, device)
				GROUP BY d.provider, d.username, d.device
				HAVING d.generation <> max(o.generation) OR d.generation <> count(o.generation)
			)`).Scan(&ok)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("inconsistent PKI database")
	}
	// SQLite's structural checks cannot detect a change to the DER bytes.
	// Check history too: revoked fingerprints must never become reusable.
	rows, err := tx.Query("SELECT " + columns + " FROM operations")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if _, err := readRecord(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (s *Store) Close() error {
	return s.db.Close()
}

const columns = "id, action, provider, username, device, generation, der, fingerprint"
const current = " FROM devices JOIN operations USING (provider, username, device, generation)"
const byID = "SELECT " + columns + " FROM operations WHERE id=?"

func readRecord(row interface{ Scan(...any) error }) (pki.Record, error) {
	var r pki.Record
	var fingerprint []byte
	err := row.Scan(&r.ID, &r.Action, &r.Device.Provider, &r.Device.User, &r.Device.Name, &r.Generation, &r.DER, &fingerprint)
	if err != nil {
		return pki.Record{}, err
	}
	r.Expected = r.Generation - 1
	r.Revoked = r.Action == "revoke"
	if !r.Revoked {
		sum := sha256.Sum256(r.DER)
		if !bytes.Equal(sum[:], fingerprint) {
			return pki.Record{}, errors.New("invalid PKI certificate fingerprint")
		}
	}
	return r, nil
}

func (s *Store) List(ctx context.Context, provider string) ([]pki.Record, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+columns+current+" WHERE provider=? ORDER BY username, device", provider)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []pki.Record
	for rows.Next() {
		r, err := readRecord(rows)
		if err != nil {
			return nil, err
		}
		records = append(records, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return records, nil
}

func (s *Store) Operation(ctx context.Context, id string) (pki.Record, error) {
	return operation(s.db.QueryRowContext(ctx, byID, id))
}

func operation(row *sql.Row) (pki.Record, error) {
	r, err := readRecord(row)
	if errors.Is(err, sql.ErrNoRows) {
		return pki.Record{}, pki.ErrOperationNotFound
	}
	return r, err
}

func (s *Store) Apply(ctx context.Context, c pki.Change) (pki.Record, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return pki.Record{}, err
	}
	defer tx.Rollback()
	// A retry after a lost reply must not test or alter the latest generation.
	r, err := operation(tx.QueryRowContext(ctx, byID, c.ID))
	if err == nil {
		if !r.Change.Equal(c) {
			return pki.Record{}, pki.ErrConflict
		}
		return r, nil
	}
	if !errors.Is(err, pki.ErrOperationNotFound) {
		return pki.Record{}, err
	}

	fingerprint, err := validate(c)
	if err != nil {
		return pki.Record{}, err
	}
	if c.Action == "revoke" {
		c.DER = nil
	}
	if err := advance(ctx, tx, c); err != nil {
		return pki.Record{}, err
	}
	// Keep fingerprints unique even after revocation and across devices.
	d := c.Device
	res, err := tx.ExecContext(ctx, `INSERT INTO operations (id, action, provider, username, device, generation, der, fingerprint)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(fingerprint) DO NOTHING`,
		c.ID, c.Action, d.Provider, d.User, d.Name, c.Expected+1, c.DER, fingerprint)
	if err != nil {
		return pki.Record{}, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return pki.Record{}, err
	}
	if n != 1 {
		return pki.Record{}, pki.ErrConflict
	}
	if err := tx.Commit(); err != nil {
		return pki.Record{}, err
	}
	return pki.Record{Change: c, Generation: c.Expected + 1, Revoked: c.Action == "revoke"}, nil
}

func validate(c pki.Change) ([]byte, error) {
	for _, name := range []string{c.ID, c.Device.Provider, c.Device.User, c.Device.Name} {
		if strings.TrimSpace(name) == "" || !utf8.ValidString(name) || strings.ContainsRune(name, 0) {
			return nil, errors.New("invalid PKI operation or device")
		}
	}
	switch c.Action {
	case "issue", "reissue":
		// Accept a single public certificate. The coordinator checks trust
		// and verifies the device before admitting the change.
		if _, err := x509.ParseCertificate(c.DER); err != nil {
			return nil, errors.New("invalid PKI certificate")
		}
		sum := sha256.Sum256(c.DER)
		return sum[:], nil
	case "revoke":
		if len(c.DER) != 0 {
			return nil, errors.New("unexpected certificate on revoke")
		}
		return nil, nil
	default:
		return nil, errors.New("invalid PKI action")
	}
}

func advance(ctx context.Context, tx *sql.Tx, c pki.Change) error {
	d := c.Device
	var generation uint64
	var active bool
	err := tx.QueryRowContext(ctx, "SELECT generation, action <> 'revoke'"+current+
		" WHERE provider=? AND username=? AND device=?", d.Provider, d.User, d.Name).Scan(&generation, &active)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	needsActive := c.Action == "reissue" || c.Action == "revoke"
	if generation != c.Expected || generation >= math.MaxInt64 || active != needsActive {
		return pki.ErrConflict
	}
	if generation == 0 {
		_, err = tx.ExecContext(ctx, "INSERT INTO users(provider,username) VALUES(?,?) ON CONFLICT DO NOTHING", d.Provider, d.User)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO devices(provider,username,device,generation) VALUES(?,?,?,1)", d.Provider, d.User, d.Name)
		return err
	}
	_, err = tx.ExecContext(ctx, "UPDATE devices SET generation=generation+1 WHERE provider=? AND username=? AND device=?", d.Provider, d.User, d.Name)
	return err
}
