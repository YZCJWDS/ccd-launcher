package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// Authenticated candidates have independent observation records. Rejecting
// one must never advance the accepted sequence or quarantine another digest,
// but a rejected expiry must not disappear when that candidate is replayed.
type candidateTimeRecord struct {
	SchemaVersion int    `json:"schema_version"`
	Sequence      uint64 `json:"sequence"`
	Digest        string `json:"manifest_digest"`
	LastWall      string `json:"last_wall,omitempty"`
	Status        string `json:"status"`
}

func (s Store) candidateTimePath(sequence uint64, digest string) string {
	return filepath.Join(s.Dir, "protocol-cache", fmt.Sprintf("%d-%s.candidate-time.json", sequence, digest))
}

// checkCandidateTimeLocked is called only after authentication, under the
// writer lock, before any candidate expiry sample. A durable checking record
// precedes that sample, so interrupted observations also refuse same-digest
// reuse. These records are local observations, never authenticated UTC.
func (s Store) checkCandidateTimeLocked(m *Manifest, digest string, earlier *processObservation) (time.Time, time.Duration, error) {
	r := candidateTimeRecord{SchemaVersion: 1, Sequence: m.Sequence, Digest: digest, Status: "ready"}
	path := s.candidateTimePath(m.Sequence, digest)
	data, err := os.ReadFile(path)
	if err == nil {
		if len(data) > 64<<10 {
			return time.Time{}, 0, errors.New("candidate time record exceeds size limit")
		}
		d := json.NewDecoder(bytes.NewReader(data))
		d.DisallowUnknownFields()
		r = candidateTimeRecord{}
		if err = d.Decode(&r); err != nil {
			return time.Time{}, 0, fmt.Errorf("candidate time record unreadable: %w", err)
		}
		if err = d.Decode(new(any)); err != io.EOF || r.SchemaVersion != 1 || r.Sequence != m.Sequence || r.Digest != digest {
			return time.Time{}, 0, errors.New("candidate time record differs from signed metadata")
		}
		if r.Status != "ready" {
			return time.Time{}, 0, errors.New("candidate time observation quarantined or interrupted; another signed sequence is required")
		}
		last, parseErr := time.Parse(time.RFC3339, r.LastWall)
		if parseErr != nil || last.IsZero() {
			return time.Time{}, 0, errors.New("candidate time observation is invalid")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return time.Time{}, 0, err
	}
	write := func() error {
		b, marshalErr := json.Marshal(r)
		if marshalErr != nil {
			return marshalErr
		}
		return atomicWrite(path, b)
	}
	r.Status = "checking"
	if err = write(); err != nil {
		return time.Time{}, 0, err
	}
	wall, mono := s.now().UTC(), s.monotonic()
	last, _ := time.Parse(time.RFC3339, r.LastWall)
	effective := wall
	if last.After(effective) {
		effective = last
	}
	identity := TrustState{MaxSequence: m.Sequence, ManifestDigest: digest}
	if floor := s.observationFloor(identity, mono); floor.After(effective) {
		effective = floor
	}
	r.Status = "ready"
	if wall.Add(clockSamplingTolerance).Before(last) || validateManifestTime(m, effective) != nil {
		r.Status = "blocked"
	}
	if earlier != nil {
		if mono < earlier.mono || wall.Add(clockSamplingTolerance).Before(earlier.wall) {
			r.Status = "blocked"
		} else if floor := earlier.wall.Add(mono - earlier.mono); floor.After(effective) {
			effective = floor
		}
		if validateManifestTime(m, effective) != nil {
			r.Status = "blocked"
		}
	}
	r.LastWall = effective.Format(time.RFC3339Nano)
	if err = write(); err != nil {
		return time.Time{}, 0, err
	}
	if r.Status != "ready" {
		return time.Time{}, 0, errors.New("candidate expired or clock rolled back; another signed sequence is required")
	}
	s.rememberObservation(identity, effective, mono)
	return effective, mono, nil
}
