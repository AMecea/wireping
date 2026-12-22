// Package store keeps check results, incidents and outgoing notifications in SQLite.
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"

	"uptimed/internal/probe"
)

const (
	keepResults   = 7 * 24 * time.Hour
	keepSummaries = 365 * 24 * time.Hour

	// A claimed notification that was not finished in this time is sent again.
	ClaimTime = 30 * time.Second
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
CREATE TABLE IF NOT EXISTS incidents (
	id TEXT PRIMARY KEY, org TEXT NOT NULL, check_id TEXT NOT NULL, kind TEXT NOT NULL,
	opened INTEGER NOT NULL, resolved INTEGER, reason TEXT NOT NULL, fingerprint TEXT NOT NULL, level INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS one_open_incident ON incidents (org, check_id, kind) WHERE resolved IS NULL;
CREATE TABLE IF NOT EXISTS notifications (
	id INTEGER PRIMARY KEY, key TEXT NOT NULL UNIQUE, org TEXT NOT NULL, incident_id TEXT NOT NULL, destination TEXT NOT NULL,
	payload BLOB NOT NULL, state TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0,
	created INTEGER NOT NULL, due INTEGER NOT NULL, claimed_until INTEGER NOT NULL DEFAULT 0, finished INTEGER, error TEXT
);
CREATE INDEX IF NOT EXISTS pending_notifications ON notifications (due) WHERE state = 'pending';
CREATE INDEX IF NOT EXISTS incident_notifications ON notifications (incident_id, destination);
`

type Store struct {
	db  *sql.DB
	pks map[[2]string]int64
}

type Incident struct {
	ID, Org, CheckID, Kind string
	Opened                 time.Time
	Reason                 string
	Fingerprint            string // certificate expiry only
	Level                  int    // certificate expiry only: the warning day reached
}

// Notification is one message to one destination. The same Key is never stored twice.
type Notification struct {
	ID                   int64
	Key, IncidentID, Org string
	Destination          string
	Payload              []byte
	Attempts             int
	Created              time.Time
}

func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "uptimed.db")+
		"?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // one writer, and little memory
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("open database: %w", err)
	}
	return &Store{db: db, pks: map[[2]string]int64{}}, nil
}

func (s *Store) Close() error { return s.db.Close() }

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
		old := now.Add(-keepSummaries).Unix()
		for _, q := range []struct {
			sql string
			arg int64
		}{
			{`DELETE FROM results WHERE at < ?`, now.Add(-keepResults).UnixMilli()},
			{`DELETE FROM hourly WHERE hour < ?`, old},
			{`DELETE FROM notifications WHERE state != 'pending' AND created < ?
				AND incident_id NOT IN (SELECT id FROM incidents WHERE resolved IS NULL)`, old},
			{`DELETE FROM incidents WHERE resolved < ?`, old},
		} {
			if _, err := tx.Exec(q.sql, q.arg); err != nil {
				return err
			}
		}
		return nil
	})
}

// OpenIncidents returns the incidents that have not been resolved.
func (s *Store) OpenIncidents() ([]*Incident, error) {
	rows, err := s.db.Query(`SELECT id, org, check_id, kind, opened, reason, fingerprint, level FROM incidents WHERE resolved IS NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Incident
	for rows.Next() {
		var i Incident
		var opened int64
		if err := rows.Scan(&i.ID, &i.Org, &i.CheckID, &i.Kind, &opened, &i.Reason, &i.Fingerprint, &i.Level); err != nil {
			return nil, err
		}
		i.Opened = time.Unix(opened, 0)
		out = append(out, &i)
	}
	return out, rows.Err()
}

// SaveIncident stores a new or changed incident together with its
// notifications: either all of it is saved, or none.
func (s *Store) SaveIncident(i *Incident, notes []Notification) error {
	return s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO incidents (id, org, check_id, kind, opened, reason, fingerprint, level) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (id) DO UPDATE SET reason = excluded.reason, level = excluded.level`,
			i.ID, i.Org, i.CheckID, i.Kind, i.Opened.Unix(), i.Reason, i.Fingerprint, i.Level); err != nil {
			return err
		}
		return queue(tx, i, notes)
	})
}

// ResolveIncident closes an incident and tells every destination that heard about it.
func (s *Store) ResolveIncident(i *Incident, at time.Time, payload []byte) error {
	return s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE incidents SET resolved = ? WHERE id = ?`, at.Unix(), i.ID); err != nil {
			return err
		}
		rows, err := tx.Query(`SELECT DISTINCT destination FROM notifications WHERE incident_id = ? AND state != 'failed'`, i.ID)
		if err != nil {
			return err
		}
		defer rows.Close()
		var notes []Notification
		for rows.Next() {
			n := Notification{Payload: payload, Created: at}
			if err := rows.Scan(&n.Destination); err != nil {
				return err
			}
			n.Key = i.ID + "/resolved/" + n.Destination
			notes = append(notes, n)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		return queue(tx, i, notes)
	})
}

func queue(tx *sql.Tx, i *Incident, notes []Notification) error {
	for _, n := range notes {
		if _, err := tx.Exec(`INSERT INTO notifications (key, org, incident_id, destination, payload, created, due) VALUES (?, ?, ?, ?, ?, ?, 0)
			ON CONFLICT (key) DO NOTHING`,
			n.Key, i.Org, i.ID, n.Destination, n.Payload, n.Created.Unix()); err != nil {
			return err
		}
	}
	return nil
}

// Claim takes notifications that are due. The claim is saved before anything is
// sent, so a crash leads to a late repeat rather than a lost alert. Messages of
// one incident to one destination keep their order.
func (s *Store) Claim(now time.Time, limit int) ([]Notification, error) {
	rows, err := s.db.Query(`UPDATE notifications SET claimed_until = ?1, attempts = attempts + 1 WHERE id IN (
			SELECT id FROM notifications n WHERE state = 'pending' AND due <= ?2 AND claimed_until <= ?2
			AND NOT EXISTS (SELECT 1 FROM notifications e WHERE e.incident_id = n.incident_id
				AND e.destination = n.destination AND e.state = 'pending' AND e.id < n.id)
			ORDER BY id LIMIT ?3)
		RETURNING id, key, org, incident_id, destination, payload, attempts, created`,
		now.Add(ClaimTime).Unix(), now.Unix(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Notification
	for rows.Next() {
		var n Notification
		var created int64
		if err := rows.Scan(&n.ID, &n.Key, &n.Org, &n.IncidentID, &n.Destination, &n.Payload, &n.Attempts, &created); err != nil {
			return nil, err
		}
		n.Created = time.Unix(created, 0)
		out = append(out, n)
	}
	return out, rows.Err()
}

func (s *Store) MarkSent(id int64, at time.Time) error {
	_, err := s.db.Exec(`UPDATE notifications SET state = 'sent', finished = ?, error = NULL WHERE id = ?`, at.Unix(), id)
	return err
}

func (s *Store) MarkFailed(id int64, at time.Time, reason string) error {
	_, err := s.db.Exec(`UPDATE notifications SET state = 'failed', finished = ?, error = ? WHERE id = ?`, at.Unix(), reason, id)
	return err
}

func (s *Store) RetryAt(id int64, due time.Time, reason string) error {
	_, err := s.db.Exec(`UPDATE notifications SET due = ?, claimed_until = 0, error = ? WHERE id = ?`, due.Unix(), reason, id)
	return err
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
	err = s.db.QueryRow(`SELECT pk, cert_expires FROM checks WHERE org = ? AND id = ?`, org, id).Scan(&pk, &cert)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	} else if err != nil {
		return out, err
	}
	if cert.Valid {
		out.CertExpires = time.Unix(cert.Int64, 0)
	}
	var last int64
	err = s.db.QueryRow(`SELECT at, IFNULL(failure, ''), IFNULL(error, '') FROM results WHERE check_pk = ? ORDER BY at DESC LIMIT 1`, pk).
		Scan(&last, &out.Failure, &out.Error)
	if err == nil {
		out.Last = time.UnixMilli(last)
	} else if !errors.Is(err, sql.ErrNoRows) {
		return out, err
	}
	rows, err := s.db.Query(`SELECT runs, good, times FROM hourly WHERE check_pk = ? AND hour >= ?`, pk, since.Truncate(time.Hour).Unix())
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
