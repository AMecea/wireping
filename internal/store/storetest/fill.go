// Package storetest generates history, to measure and to show how the program
// deals with a full database.
package storetest

import (
	"database/sql"
	"encoding/json"
	"math"
	"math/rand/v2"
	"path/filepath"
	"time"

	"wireping/internal/store"
)

// Check describes the results to generate for one check.
type Check struct {
	ID       string
	Interval time.Duration
	Usual    time.Duration // response time
	Plain    bool          // without TLS
	Cert     time.Time     // when the certificate expires, if there is one
	Fails    float64       // share of runs
	Slow     time.Time     // around this time it was slower
}

// Fill writes a week of results and a year of hourly summaries for an
// organization, as they would be at the time now. dir must not be in use.
func Fill(dir, org string, checks []Check, now time.Time) error {
	s, err := store.Open(dir)
	if err != nil {
		return err
	}
	pks := make([]int64, len(checks))
	for i, c := range checks {
		if pks[i], err = s.Register(org, c.ID); err != nil {
			return err
		}
	}
	if err := s.Close(); err != nil {
		return err
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "wireping.db"))
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	for i, c := range checks {
		if err := fill(db, pks[i], c, now, rand.New(rand.NewPCG(uint64(i), uint64(len(dir))))); err != nil {
			return err
		}
	}
	return nil
}

func fill(db *sql.DB, pk int64, c Check, now time.Time, rnd *rand.Rand) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if !c.Cert.IsZero() {
		if _, err := tx.Exec(`UPDATE checks SET cert_expires = ? WHERE pk = ?`, c.Cert.Unix(), pk); err != nil {
			return err
		}
	}
	result, err := tx.Prepare(`INSERT OR IGNORE INTO results VALUES (?, ?, NULLIF(?, ''), NULLIF(?, 0), ?, ?, ?, ?, ?, ?, NULLIF(?, ''))`)
	if err != nil {
		return err
	}
	hourly, err := tx.Prepare(`INSERT OR REPLACE INTO hourly VALUES (?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	for hour := now.Add(-365 * 24 * time.Hour).Truncate(time.Hour); hour.Before(now); hour = hour.Add(time.Hour) {
		var times store.Histogram
		runs, good := 0, 0
		day := 1 + 0.12*math.Sin(float64(hour.Hour())/24*2*math.Pi)
		if !c.Slow.IsZero() {
			day += 0.9 * math.Exp(-math.Pow(hour.Sub(c.Slow).Hours(), 2)/6)
		}
		for at := hour.Add(time.Duration(rnd.Int64N(int64(c.Interval)))); at.Before(hour.Add(time.Hour)) && at.Before(now); at = at.Add(c.Interval) {
			runs++
			total := time.Duration(float64(c.Usual) * day * math.Exp(rnd.NormFloat64()*0.18))
			failure, reason, status := "", "", 200
			if rnd.Float64() < c.Fails {
				failure, reason, status = "down", "status 503, expected 200-399", 503
			} else {
				good++
				times.Add(total)
			}
			if at.Before(now.Add(-7 * 24 * time.Hour)) {
				continue
			}
			share := func(f float64) int64 { return int64(float64(total.Microseconds()) * f) }
			dns, connect, tls, wait, download := share(.03), share(.1), share(.18), share(.62), share(.06)
			if c.Plain {
				dns, connect, tls, wait, download, status = 0, share(1), 0, 0, 0, 0
			}
			if _, err := result.Exec(pk, at.UnixMilli(), failure, status, total.Microseconds(), dns, connect, tls, wait, download, reason); err != nil {
				return err
			}
		}
		if runs == 0 {
			continue
		}
		// The short form that the database has, too.
		b, err := json.Marshal(times)
		if err != nil {
			return err
		}
		var short []byte
		if err := json.Unmarshal(b, &short); err != nil {
			return err
		}
		if _, err := hourly.Exec(pk, hour.Unix(), runs, good, short); err != nil {
			return err
		}
	}
	return tx.Commit()
}
