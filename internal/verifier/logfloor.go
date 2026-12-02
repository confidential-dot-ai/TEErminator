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
// it. A lock file serialises raises across processes, so a lower position
// never replaces a higher one; the rename lets readers that take no lock see
// one floor or the other.
func (s floorStore) raise(pin policylog.Pin, position policylog.Ref) error {
	data, err := json.Marshal(storedFloor{Pin: pin.String(), Floor: position.String()})
	if err != nil {
		return err
	}
	unlock, err := s.lock(pin)
	if err != nil {
		return fmt.Errorf("lock the log floor: %w", err)
	}
	defer unlock()
	stored, ok, err := s.load(pin)
	if err != nil {
		return err
	}
	if ok && stored.Seq >= position.Seq {
		return nil
	}
	if err := s.write(pin, data); err != nil {
		return fmt.Errorf("store the log floor: %w", err)
	}
	return nil
}

// lock takes pin's floor lock, blocking while another raise holds it.
func (s floorStore) lock(pin policylog.Pin) (unlock func(), err error) {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(s.path(pin)+".lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockExclusive(f); err != nil {
		_ = f.Close() // the lock error is the one to report
		return nil, err
	}
	return func() { _ = f.Close() }, nil // closing releases the lock
}

func (s floorStore) write(pin policylog.Pin, data []byte) error {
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
