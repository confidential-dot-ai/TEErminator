package verifier

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/confidential-dot-ai/TEErminator/internal/policylog"
	"github.com/confidential-dot-ai/TEErminator/internal/strictjson"
)

// floorStore keeps, per policy pin, the newest node position a verdict
// accepted: the floor every later verdict for that pin must reach. It lives
// outside the config, so a raise restarts no tunnel.
type floorStore struct {
	dir string
}

// storedFloor is a floor file.
type storedFloor struct {
	Pin   string `json:"pin"`
	Floor string `json:"floor"`
}

// maxFloorWrites bounds the attempts to raise a floor that other processes
// keep raising.
const maxFloorWrites = 5

func (s floorStore) path(pin policylog.Pin) string {
	sum := sha256.Sum256([]byte(pin.String()))
	return filepath.Join(s.dir, hex.EncodeToString(sum[:])+".json")
}

// load returns pin's floor, false when none is stored. A file that does not
// parse, or names another pin, is an error: the floor fails closed.
func (s floorStore) load(pin policylog.Pin) (policylog.Ref, bool, error) {
	path := s.path(pin)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return policylog.Ref{}, false, nil
	}
	if err != nil {
		return policylog.Ref{}, false, fmt.Errorf("read the log floor: %w", err)
	}
	if err := strictjson.Validate(data); err != nil {
		return policylog.Ref{}, false, fmt.Errorf("log floor %s: %w", path, err)
	}
	var stored storedFloor
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&stored); err != nil {
		return policylog.Ref{}, false, fmt.Errorf("log floor %s: %w", path, err)
	}
	if stored.Pin != pin.String() {
		return policylog.Ref{}, false, fmt.Errorf("log floor %s is for pin %q, not %q", path, stored.Pin, pin)
	}
	floor, err := policylog.ParseRef(stored.Floor)
	if err != nil {
		return policylog.Ref{}, false, fmt.Errorf("log floor %s: %w", path, err)
	}
	return floor, true, nil
}

// raise stores position as pin's floor unless the stored floor is at or past
// it. It writes a temporary file and renames it over the floor, so a reader
// sees one floor or the other. Two writers can still race, so it reads the
// floor back and writes again while the floor is below position.
func (s floorStore) raise(pin policylog.Pin, position policylog.Ref) error {
	data, err := json.Marshal(storedFloor{Pin: pin.String(), Floor: position.String()})
	if err != nil {
		return err
	}
	for writes := 0; ; writes++ {
		stored, ok, err := s.load(pin)
		if err != nil {
			return err
		}
		if ok && stored.Seq >= position.Seq {
			return nil
		}
		if writes == maxFloorWrites {
			return fmt.Errorf("store the log floor: %s keeps changing", s.path(pin))
		}
		if err := s.write(pin, data); err != nil {
			return fmt.Errorf("store the log floor: %w", err)
		}
	}
}

func (s floorStore) write(pin policylog.Pin, data []byte) error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, ".floor-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // gone after the rename
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close() // the write error is the one to report
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path(pin))
}
