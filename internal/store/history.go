package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"wireping/internal/probe"
)

const (
	maxSlots    = 400
	maxFailures = 50
)

// Period is a span of time in equal slots, one for each point of a graph.
type Period struct {
	From  time.Time
	Step  time.Duration
	Slots int
}

// Valid tells whether results can be summed up this way. Slots of whole hours
// come from the hourly summaries, shorter ones from every single result.
func (p Period) Valid() bool {
	short := p.Step >= time.Minute && p.Step < time.Hour && p.Step*time.Duration(p.Slots) <= 24*time.Hour
	long := p.Step >= time.Hour && p.Step <= 31*24*time.Hour && p.Step%time.Hour == 0 && p.From.Equal(p.From.Truncate(time.Hour))
	return p.Slots > 0 && p.Slots <= maxSlots && (short || long)
}

func (p Period) end() time.Time { return p.From.Add(p.Step * time.Duration(p.Slots)) }

// Slot sums up the runs of a check in one part of a period. Runs that this
// machine was unable to make are not counted.
type Slot struct {
	N          int // position in the period
	Runs, Good int
	Times      Histogram // of the good ones
}

// Run is one result.
type Run struct {
	At      time.Time
	Failure probe.Failure `json:",omitempty"`
	Error   string        `json:",omitempty"`
	Status  int           `json:",omitempty"`
	Timing  probe.Timing
}

// Recent is a check at a glance.
type Recent struct {
	Last  *Run
	Cert  time.Time `json:",omitzero"` // when the certificate expires
	Slots []Slot    // without those that have no runs
}

// History is everything about one check.
type History struct {
	Recent
	Passed   *Run  // the latest one without a failure
	Failures []Run // of the last 24 hours, newest first
}

const runColumns = `at, IFNULL(failure, ''), IFNULL(error, ''), IFNULL(status, 0), total, dns, connect, tls, wait, download`

func scanRun(scan func(...any) error) (*Run, error) {
	var r Run
	var at int64
	t := &r.Timing
	err := scan(&at, &r.Failure, &r.Error, &r.Status, &t.Total, &t.DNS, &t.Connect, &t.TLS, &t.Wait, &t.Download)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	r.At = time.UnixMilli(at)
	for _, d := range []*time.Duration{&t.Total, &t.DNS, &t.Connect, &t.TLS, &t.Wait, &t.Download} {
		*d *= time.Microsecond
	}
	return &r, err
}

func (s *Store) lastRun(ctx context.Context, pk int64, where string) (*Run, error) {
	return scanRun(s.read.QueryRowContext(ctx, `SELECT `+runColumns+` FROM results WHERE check_pk = ? `+where+` ORDER BY at DESC LIMIT 1`, pk).Scan)
}

// Recent sums up every check of an organization that has results.
func (s *Store) Recent(ctx context.Context, org string, p Period) (map[string]*Recent, error) {
	if !p.Valid() || p.Step < time.Hour {
		return nil, errors.New("invalid period")
	}
	type check struct {
		id string
		Recent
	}
	byKey := map[int64]*check{}
	rows, err := s.read.QueryContext(ctx, `SELECT pk, id, cert_expires FROM checks WHERE org = ?`, org)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var pk int64
		var c check
		var cert sql.NullInt64
		if err := rows.Scan(&pk, &c.id, &cert); err != nil {
			return nil, err
		}
		c.Cert = expiry(cert)
		byKey[pk] = &c
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	out := map[string]*Recent{}
	for pk, c := range byKey {
		if c.Last, err = s.lastRun(ctx, pk, ""); err != nil {
			return nil, err
		}
		if c.Slots, err = s.summed(ctx, pk, p); err != nil {
			return nil, err
		}
		if c.Last != nil || len(c.Slots) > 0 { // otherwise it was removed long ago
			out[c.id] = &c.Recent
		}
	}
	return out, nil
}

// History returns the details of one check, or nil if it has never run here.
func (s *Store) History(ctx context.Context, org, id string, p Period) (*History, error) {
	if !p.Valid() {
		return nil, errors.New("invalid period")
	}
	var pk int64
	var cert sql.NullInt64
	err := s.read.QueryRowContext(ctx, `SELECT pk, cert_expires FROM checks WHERE org = ? AND id = ?`, org, id).Scan(&pk, &cert)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	out := &History{Recent: Recent{Cert: expiry(cert)}}
	if out.Last, err = s.lastRun(ctx, pk, ""); err != nil {
		return nil, err
	}
	if out.Passed, err = s.lastRun(ctx, pk, "AND failure IS NULL"); err != nil {
		return nil, err
	}
	if p.Step < time.Hour {
		out.Slots, err = s.counted(ctx, pk, p)
	} else {
		out.Slots, err = s.summed(ctx, pk, p)
	}
	if err != nil {
		return nil, err
	}
	rows, err := s.read.QueryContext(ctx, `SELECT `+runColumns+` FROM results
		WHERE check_pk = ? AND at >= ? AND failure IS NOT NULL ORDER BY at DESC LIMIT ?`, pk, time.Now().Add(-24*time.Hour).UnixMilli(), maxFailures)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		r, err := scanRun(rows.Scan)
		if err != nil {
			return nil, err
		}
		out.Failures = append(out.Failures, *r)
	}
	return out, rows.Err()
}

func expiry(cert sql.NullInt64) (at time.Time) {
	if cert.Valid {
		at = time.Unix(cert.Int64, 0)
	}
	return at
}

// summed fills the slots from the hourly summaries.
func (s *Store) summed(ctx context.Context, pk int64, p Period) (out []Slot, err error) {
	rows, err := s.read.QueryContext(ctx, `SELECT hour, runs, good, times FROM hourly
		WHERE check_pk = ? AND hour >= ? AND hour < ? ORDER BY hour`, pk, p.From.Unix(), p.end().Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var hour int64
		var runs, good int
		var times sql.RawBytes
		if err := rows.Scan(&hour, &runs, &good, &times); err != nil {
			return nil, err
		}
		slot := slotAt(&out, p, time.Unix(hour, 0))
		slot.Runs += runs
		slot.Good += good
		h := decode(times)
		slot.Times.Merge(&h)
	}
	return out, rows.Err()
}

// counted fills the slots from single results.
func (s *Store) counted(ctx context.Context, pk int64, p Period) (out []Slot, err error) {
	rows, err := s.read.QueryContext(ctx, `SELECT at, IFNULL(failure, ''), total FROM results
		WHERE check_pk = ? AND at >= ? AND at < ? ORDER BY at`, pk, p.From.UnixMilli(), p.end().UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var at, total int64
		var failure probe.Failure
		if err := rows.Scan(&at, &failure, &total); err != nil {
			return nil, err
		}
		if failure == probe.Unable {
			continue
		}
		slot := slotAt(&out, p, time.UnixMilli(at))
		slot.Runs++
		if failure == probe.OK {
			slot.Good++
			slot.Times.Add(time.Duration(total) * time.Microsecond)
		}
	}
	return out, rows.Err()
}

// slotAt returns the slot for a time, which is never before that of the last call.
func slotAt(out *[]Slot, p Period, at time.Time) *Slot {
	n := int(at.Sub(p.From) / p.Step)
	if l := len(*out); l == 0 || (*out)[l-1].N != n {
		*out = append(*out, Slot{N: n})
	}
	return &(*out)[len(*out)-1]
}
