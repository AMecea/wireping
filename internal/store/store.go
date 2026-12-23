// Package store keeps the results of this node's checks in SQLite.
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"

	"wireping/internal/probe"
)

const (
	keepResults   = 7 * 24 * time.Hour
	keepSummaries = 365 * 24 * time.Hour
)

const schema = `
CREATE TABLE IF NOT EXISTS checks (
	pk INTEGER PRIMARY KEY, org TEXT NOT NULL, id TEXT NOT NULL, cert_expires INTEGER, UNIQUE (org, id)
);
CREATE TABLE IF NOT EXISTS results (
	check_pk INTEGER, at INTEGER, failure TEXT, status INTEGER, total INTEGER,
	dns INTEGER, connect INTEGER, tls INTEGER, wait INTEGER, download INTEGER, error TEXT,
	PRIMARY KEY (check_pk, at)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS hourly (
	check_pk INTEGER, hour INTEGER, runs INTEGER, good INTEGER, times BLOB,
	PRIMARY KEY (check_pk, hour)
) WITHOUT ROWID;
`

type Store struct {
	db    *sql.DB
	read  *sql.DB       // for people looking at results, who must not hold up new ones
	saved atomic.Uint64 // results since the start
}

func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	file := "file:" + filepath.Join(dir, "wireping.db") + "?_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", file+"&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // one writer, and little memory
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("open database: %w", err)
	}
	// With a write-ahead log, reading and writing do not wait for each other.
	read, err := sql.Open("sqlite", file+"&_pragma=query_only(1)&_pragma=cache_size(-1000)")
	if err != nil {
		db.Close()
		return nil, err
	}
	read.SetMaxOpenConns(2)
	read.SetConnMaxIdleTime(time.Minute)
	return &Store{db: db, read: read}, nil
}

func (s *Store) Close() error { return errors.Join(s.read.Close(), s.db.Close()) }

// Saved grows with every new result.
func (s *Store) Saved() uint64 { return s.saved.Load() }

func (s *Store) tx(f func(*sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := f(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// Register returns the short key results are stored under.
func (s *Store) Register(org, id string) (pk int64, err error) {
	err = s.db.QueryRow(`INSERT INTO checks (org, id) VALUES (?, ?)
		ON CONFLICT DO UPDATE SET org = org RETURNING pk`, org, id).Scan(&pk)
	return pk, err
}

func (s *Store) AddResult(pk int64, r probe.Result) error {
	defer s.saved.Add(1)
	return s.tx(func(tx *sql.Tx) error {
		us := time.Duration.Microseconds
		t := r.Timing
		if _, err := tx.Exec(`INSERT OR REPLACE INTO results VALUES (?, ?, NULLIF(?, ''), NULLIF(?, 0), ?, ?, ?, ?, ?, ?, NULLIF(?, ''))`,
			pk, r.At.UnixMilli(), string(r.Failure), r.Status, us(t.Total), us(t.DNS), us(t.Connect), us(t.TLS), us(t.Wait), us(t.Download), r.Error); err != nil {
			return err
		}
		if r.Cert != nil {
			if _, err := tx.Exec(`UPDATE checks SET cert_expires = ? WHERE pk = ? AND cert_expires IS NOT ?`,
				r.Cert.NotAfter.Unix(), pk, r.Cert.NotAfter.Unix()); err != nil {
				return err
			}
		}
		if r.Failure == probe.Unable {
			return nil // not the target's fault, so it does not count for the uptime
		}
		hour := r.At.Truncate(time.Hour).Unix()
		var blob []byte
		err := tx.QueryRow(`SELECT times FROM hourly WHERE check_pk = ? AND hour = ?`, pk, hour).Scan(&blob)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		good := 0
		h := decode(blob)
		if r.Failure == probe.OK {
			good = 1
			h.Add(t.Total)
		}
		_, err = tx.Exec(`INSERT INTO hourly VALUES (?1, ?2, 1, ?3, ?4)
			ON CONFLICT DO UPDATE SET runs = runs + 1, good = good + ?3, times = ?4`, pk, hour, good, h.encode())
		return err
	})
}

// Prune removes data past its retention time.
func (s *Store) Prune(now time.Time) error {
	return s.tx(func(tx *sql.Tx) error {
		for _, q := range []struct {
			sql string
			arg int64
		}{
			{`DELETE FROM results WHERE at < ?`, now.Add(-keepResults).UnixMilli()},
			{`DELETE FROM hourly WHERE hour < ?`, now.Add(-keepSummaries).Unix()},
		} {
			if _, err := tx.Exec(q.sql, q.arg); err != nil {
				return err
			}
		}
		return nil
	})
}

// Summary describes a check over a period.
type Summary struct {
	Runs, Good  int
	Median, P95 time.Duration
	Failure     string // of the latest run
	Error       string
	Last        time.Time
	CertExpires time.Time
}

func (s *Store) Summary(org, id string, since time.Time) (out Summary, err error) {
	var pk int64
	var cert sql.NullInt64
	err = s.read.QueryRow(`SELECT pk, cert_expires FROM checks WHERE org = ? AND id = ?`, org, id).Scan(&pk, &cert)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	} else if err != nil {
		return out, err
	}
	if cert.Valid {
		out.CertExpires = time.Unix(cert.Int64, 0)
	}
	var last int64
	err = s.read.QueryRow(`SELECT at, IFNULL(failure, ''), IFNULL(error, '') FROM results WHERE check_pk = ? ORDER BY at DESC LIMIT 1`, pk).
		Scan(&last, &out.Failure, &out.Error)
	if err == nil {
		out.Last = time.UnixMilli(last)
	} else if !errors.Is(err, sql.ErrNoRows) {
		return out, err
	}
	rows, err := s.read.Query(`SELECT runs, good, times FROM hourly WHERE check_pk = ? AND hour >= ?`, pk, since.Truncate(time.Hour).Unix())
	if err != nil {
		return out, err
	}
	defer rows.Close()
	var all Histogram
	for rows.Next() {
		var runs, good int
		var blob []byte
		if err := rows.Scan(&runs, &good, &blob); err != nil {
			return out, err
		}
		out.Runs += runs
		out.Good += good
		h := decode(blob)
		all.Merge(&h)
	}
	out.Median, out.P95 = all.Percentile(0.5), all.Percentile(0.95)
	return out, rows.Err()
}
