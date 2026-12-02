package verifier

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"

	"github.com/confidential-dot-ai/TEErminator/internal/policylog"
)

// wellKnownLog is where a C8s router serves its cluster's policy log, a page
// at a time from the from query parameter.
const wellKnownLog = "/.well-known/c8s/log"

// LogLimits bounds the reads of one policy log fetch. A zero field takes its
// default.
type LogLimits struct {
	// PageBytes bounds one page response; default DefaultLogPageBytes.
	PageBytes int64
	// TotalBytes bounds every page response of a fetch together; default
	// DefaultLogTotalBytes.
	TotalBytes int64
}

const (
	// DefaultLogPageBytes holds a 4 MiB page, the most a router serves, and
	// its envelope.
	DefaultLogPageBytes = 5 << 20
	// DefaultLogTotalBytes bounds a whole log.
	DefaultLogTotalBytes = 64 << 20
)

// fetchLog reads the policy log at origin from its genesis and verifies it
// under pin, page by page, until a page is empty or ends at the head it
// names. The served head is a hint: the verified head is the last entry
// verified. A 404 fails with log_unavailable.
func fetchLog(ctx context.Context, client *http.Client, origin *url.URL, pin policylog.Pin, limits LogLimits) (*policylog.Log, error) {
	if limits.PageBytes == 0 {
		limits.PageBytes = DefaultLogPageBytes
	}
	if limits.TotalBytes == 0 {
		limits.TotalBytes = DefaultLogTotalBytes
	}
	v := policylog.NewVerifier(pin)
	var total int64
	for {
		page, err := fetchLogPage(ctx, client, origin, v.Next(), limits.PageBytes)
		if err != nil {
			return nil, err
		}
		if total += int64(len(page)); total > limits.TotalBytes {
			return nil, logUnavailable(fmt.Errorf("the log exceeds %d bytes", limits.TotalBytes))
		}
		if err := v.AddPage(page); err != nil {
			return nil, err
		}
		// AddPage validated the page, so only the hint is read here.
		var hint struct {
			Head struct {
				Seq uint64 `json:"seq"`
			} `json:"head"`
			Entries []json.RawMessage `json:"entries"`
		}
		if err := json.Unmarshal(page, &hint); err != nil {
			return nil, &policylog.Error{Code: policylog.CodeLogInvalid, Err: err}
		}
		// INVARIANT: a page with entries moves Next, so the total bound ends the loop.
		if len(hint.Entries) == 0 || v.Next()-1 >= hint.Head.Seq {
			return v.Log()
		}
	}
}

func fetchLogPage(ctx context.Context, client *http.Client, origin *url.URL, from uint64, limit int64) ([]byte, error) {
	u := *origin
	u.Path = wellKnownLog
	u.RawQuery = url.Values{"from": {strconv.FormatUint(from, 10)}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, logUnavailable(fmt.Errorf("fetch the log from %d: %w", from, err))
	}
	defer func() { _ = resp.Body.Close() }() // the body is read in full or abandoned
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512)) // the status alone fails the fetch
		return nil, logUnavailable(fmt.Errorf("%s answered %d: %q", wellKnownLog, resp.StatusCode, body))
	}
	page, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, logUnavailable(fmt.Errorf("read the log from %d: %w", from, err))
	}
	if int64(len(page)) > limit {
		return nil, &policylog.Error{Code: policylog.CodeLogInvalid, Err: fmt.Errorf("a log page exceeds %d bytes", limit)}
	}
	return page, nil
}

func logUnavailable(err error) error {
	return &policylog.Error{Code: policylog.CodeLogUnavailable, Err: err}
}
