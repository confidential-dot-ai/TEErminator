package policylog

import (
	"errors"
	"fmt"
)

// Code classifies why a client refuses a cluster.
type Code string

const (
	// CodeLogUnavailable: the cluster serves no log.
	CodeLogUnavailable Code = "log_unavailable"
	// CodeLogInvalid: an entry fails the envelope, linkage, signature or
	// manifest checks, or the log holds no policy entry.
	CodeLogInvalid Code = "log_invalid"
	// CodeNoPolicyRole: the genesis names no policy keys.
	CodeNoPolicyRole Code = "no_policy_role"
	// CodeWrongPin: the genesis policy keys are not the pinned set.
	CodeWrongPin Code = "wrong_pin"
	// CodeEvidenceInvalid: the evidence or the transcript fails
	// verification.
	CodeEvidenceInvalid Code = "evidence_invalid"
	// CodeWrongCA: the mesh CA is not the genesis CA key.
	CodeWrongCA Code = "wrong_ca"
	// CodeLeafInvalid: the router leaf is valid for too long, or from too
	// far ahead of the client's clock.
	CodeLeafInvalid Code = "leaf_invalid"
	// CodeStampUnknown: a head stamp names no entry of the verified log, or
	// one before its first policy entry.
	CodeStampUnknown Code = "stamp_unknown"
	// CodeJournalEmpty: a journal proves no line.
	CodeJournalEmpty Code = "journal_empty"
	// CodeJournalUnmapped: a journal line is no policy entry's event, or the
	// lines do not name entries in increasing order.
	CodeJournalUnmapped Code = "journal_unmapped"
	// CodeNodeImageDenied: no node image is eligible at the stamped head,
	// or the matching one is not in force at the position.
	CodeNodeImageDenied Code = "node_image_denied"
	// CodeNodeStale: the node's position is older than the stamped head.
	CodeNodeStale Code = "node_stale"
	// CodeStateMismatch: a stamped digest is in no manifest from the
	// position on.
	CodeStateMismatch Code = "state_mismatch"
	// CodeBelowFloor: the position is below the client's floor, or the log
	// does not hold the floor.
	CodeBelowFloor Code = "below_floor"
	// CodePositionUnproven: the platform has no runtime register and the
	// caller did not opt in to the stamped position.
	CodePositionUnproven Code = "position_unproven"
)

// Error is a refusal with its code.
type Error struct {
	Code Code
	Err  error
}

func (e *Error) Error() string { return string(e.Code) + ": " + e.Err.Error() }

func (e *Error) Unwrap() error { return e.Err }

// CodeOf returns the code of the *Error in err's chain, or "" when it has
// none.
func CodeOf(err error) Code {
	if e, ok := errors.AsType[*Error](err); ok {
		return e.Code
	}
	return ""
}

func fail(code Code, format string, args ...any) *Error {
	return &Error{Code: code, Err: fmt.Errorf(format, args...)}
}
