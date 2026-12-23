package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// A time record is a required component of a TimePolicy=1 trust snapshot,
// addressed by its signed sequence/digest and anchored to accepted_at. The
// pointer is committed only after both this record and the bundle are durable.
// Observations then atomically update this component under protocol-write.lock
// without rewriting the accepted pointer, keys or cumulative revocations.
type timeRecord struct {
	SchemaVersion  int    `json:"schema_version"`
	Sequence       uint64 `json:"sequence"`
	ManifestDigest string `json:"manifest_digest"`
	AcceptedAt     string `json:"accepted_at"`
	LastWall       string `json:"last_wall"`
	Status         string `json:"status"`
	BlockedReason  string `json:"blocked_reason,omitempty"`
}

// This tolerance is only for detecting small wall/monotonic sampling skew.
// It never extends expires_at or revives a blocked snapshot.
const clockSamplingTolerance = 2 * time.Second

var processClockStart = time.Now()

type processObservation struct {
	wall time.Time
	mono time.Duration
}

var processObservations = struct {
	sync.Mutex
	bySnapshot map[string]processObservation
}{bySnapshot: make(map[string]processObservation)}

func (s Store) monotonic() time.Duration {
	if s.Monotonic != nil {
		return s.Monotonic()
	}
	return time.Since(processClockStart)
}

func (s Store) timeRecordPath(st TrustState) string {
	return filepath.Join(s.Dir, "protocol-cache", fmt.Sprintf("%d-%s.time.json", st.MaxSequence, st.ManifestDigest))
}

func newTimeRecord(st TrustState) timeRecord {
	return timeRecord{SchemaVersion: 1, Sequence: st.MaxSequence, ManifestDigest: st.ManifestDigest, AcceptedAt: st.AcceptedAt, LastWall: st.AcceptedAt, Status: "ready"}
}

func (s Store) readTimeRecord(st TrustState) (timeRecord, error) {
	var r timeRecord
	data, err := os.ReadFile(s.timeRecordPath(st))
	if err != nil {
		return r, fmt.Errorf("required protocol time record unavailable; refusing fallback: %w", err)
	}
	if len(data) > 64<<10 {
		return r, errors.New("protocol time record exceeds size limit")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err = d.Decode(&r); err != nil {
		return r, fmt.Errorf("invalid protocol time record: %w", err)
	}
	if err = d.Decode(new(any)); err != io.EOF {
		return r, errors.New("protocol time record has trailing data")
	}
	if r.SchemaVersion != 1 || r.Sequence != st.MaxSequence || r.ManifestDigest != st.ManifestDigest || r.AcceptedAt != st.AcceptedAt {
		return r, errors.New("protocol time record differs from committed trust snapshot")
	}
	accepted, e1 := time.Parse(time.RFC3339, r.AcceptedAt)
	last, e2 := time.Parse(time.RFC3339, r.LastWall)
	if e1 != nil || e2 != nil || last.Before(accepted) {
		return r, errors.New("invalid protocol time observation")
	}
	switch r.Status {
	case "ready", "checking":
		if r.BlockedReason != "" {
			return r, errors.New("inconsistent protocol time status")
		}
	case "blocked":
		if r.BlockedReason != "expired" && r.BlockedReason != "clock_rollback" {
			return r, errors.New("unknown protocol clock quarantine reason")
		}
	default:
		return r, errors.New("unknown protocol time status")
	}
	return r, nil
}

func (s Store) writeTimeRecord(r timeRecord) error {
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return atomicWrite(s.timeRecordPath(TrustState{MaxSequence: r.Sequence, ManifestDigest: r.ManifestDigest}), data)
}

func (s Store) observationKey(st TrustState) string {
	abs, err := filepath.Abs(s.Dir)
	if err != nil {
		abs = filepath.Clean(s.Dir)
	}
	return fmt.Sprintf("%s\x00%d\x00%s", abs, st.MaxSequence, st.ManifestDigest)
}

func (s Store) observationFloor(st TrustState, mono time.Duration) time.Time {
	processObservations.Lock()
	defer processObservations.Unlock()
	previous, ok := processObservations.bySnapshot[s.observationKey(st)]
	if !ok || mono < previous.mono {
		return time.Time{} // no elapsed-time claim survives a process/boot reset
	}
	return previous.wall.Add(mono - previous.mono)
}

func (s Store) rememberObservation(st TrustState, wall time.Time, mono time.Duration) {
	processObservations.Lock()
	defer processObservations.Unlock()
	processObservations.bySnapshot[s.observationKey(st)] = processObservation{wall: wall.UTC(), mono: mono}
}

// checkTimeLocked must hold protocol-write.lock and authenticate the snapshot
// first. Neither HTTP Date nor signed issued_at enters this state machine.
func (s Store) checkTimeLocked(st *TrustState, m *Manifest) error {
	if st.TimePolicy != 1 {
		// v1.6.6 has no trust pointer; its signed detached cache is imported
		// by ImportLegacy. An incomplete v1.7 pointer must never reset time.
		return errors.New("required protocol time policy is missing")
	}
	r, err := s.readTimeRecord(*st)
	if err != nil {
		return err
	}
	if r.Status == "blocked" {
		return fmt.Errorf("protocol snapshot quarantined (%s); a higher signed sequence is required", r.BlockedReason)
	}
	if r.Status == "checking" {
		return errors.New("protocol time observation was interrupted; a higher signed sequence is required")
	}
	// Write ahead before observing time. A crash or failed final write leaves
	// a durable checking record, never a reusable pre-expiry observation.
	r.Status = "checking"
	if err = s.writeTimeRecord(r); err != nil {
		return err
	}
	if s.BeforeTimeCommit != nil {
		if err = s.BeforeTimeCommit(); err != nil {
			return err
		}
	}
	wall, mono := s.now().UTC(), s.monotonic()
	last, _ := time.Parse(time.RFC3339, r.LastWall)
	effective := wall
	if last.After(effective) {
		effective = last
	}
	if floor := s.observationFloor(*st, mono); floor.After(effective) {
		effective = floor
	}
	r.Status = "ready"
	if wall.Add(clockSamplingTolerance).Before(last) {
		r.Status, r.BlockedReason = "blocked", "clock_rollback"
	} else if validateManifestTime(m, effective) != nil {
		r.Status, r.BlockedReason = "blocked", "expired"
	}
	r.LastWall = effective.Format(time.RFC3339Nano)
	if err = s.writeTimeRecord(r); err != nil {
		return err
	}
	if r.Status == "blocked" {
		return fmt.Errorf("protocol snapshot quarantined (%s); a higher signed sequence is required", r.BlockedReason)
	}
	s.rememberObservation(*st, effective, mono)
	return nil
}
