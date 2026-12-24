package mcpserver

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
	"github.com/confidential-dot-ai/TEErminator/internal/proxy"
)

const (
	checkTimeout   = 10 * time.Second
	maxDetailRunes = 1000
)

// crypto/x509 names a stored CA that shares its subject with the remote's
// issuer. It exposes that name only in the error text, quoted with %q.
var candidateCAName = regexp.MustCompile(`(candidate authority certificate )"(?:[^"\\]|\\.)*"`)

type checkInput struct {
	Local string `json:"local,omitempty" jsonschema:"local address of the one remote to check, as list_remotes reports it; omit to check every remote"`
}

type checkOutput struct {
	Remotes []checkedRemote `json:"remotes"`
}

type checkedRemote struct {
	Local           string             `json:"local"`
	Remote          string             `json:"remote"`
	Status          config.TrustStatus `json:"status"`
	Warning         string             `json:"warning"`
	UntrustedDetail string             `json:"untrusted_detail"`
}

func checkRemotes(ctx context.Context, in checkInput) (checkOutput, error) {
	cfg, err := config.Load()
	if err != nil {
		return checkOutput{}, fmt.Errorf("loading config: %w", err)
	}
	selected, err := remotesToCheck(cfg, in.Local)
	if err != nil {
		return checkOutput{}, err
	}
	// INVARIANT: the check never holds a token or URL credentials, so its detail cannot echo them.
	remotes := withoutCredentials(selected)
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	results := proxy.CheckAll(ctx, remotes, withoutNames(cfg.Certs))
	return checkOutput{Remotes: checkedRemotes(remotes, results)}, nil
}

func remotesToCheck(cfg *config.Config, local string) ([]config.Remote, error) {
	if local == "" {
		return cfg.Remotes, nil
	}
	if r := cfg.FindByLocal(local); r != nil {
		return []config.Remote{*r}, nil
	}
	// INVARIANT: an unknown local checks nothing.
	return nil, fmt.Errorf("no remote has local address %q; configured local addresses: %s", local, configuredLocals(cfg.Remotes))
}

func configuredLocals(remotes []config.Remote) string {
	if len(remotes) == 0 {
		return "none"
	}
	locals := make([]string, len(remotes))
	for i, r := range remotes {
		locals[i] = r.Local
	}
	return strings.Join(locals, ", ")
}

func withoutCredentials(remotes []config.Remote) []config.Remote {
	stripped := make([]config.Remote, len(remotes))
	for i, r := range remotes {
		r.Token = ""
		r.Remote = r.PrintableURL()
		r.DiscoveryURL = ""
		stripped[i] = r
	}
	return stripped
}

// withoutNames keeps the names of stored CAs out of trust store errors, which
// still identify an entry by its fingerprint.
func withoutNames(certs []config.Cert) []config.Cert {
	unnamed := slices.Clone(certs)
	for i := range unnamed {
		unnamed[i].CommonName = ""
	}
	return unnamed
}

func checkedRemotes(remotes []config.Remote, results []proxy.CheckResult) []checkedRemote {
	checked := make([]checkedRemote, len(remotes))
	for i, r := range remotes {
		checked[i] = checkedRemote{
			Local:           r.Local,
			Remote:          r.Remote,
			Status:          results[i].Status,
			Warning:         results[i].Warning,
			UntrustedDetail: asUntrustedDetail(results[i].Detail),
		}
	}
	return checked
}

// INVARIANT: remote-chosen text reaches the client only through here, bounded and ASCII-quoted.
func asUntrustedDetail(detail string) string {
	detail = candidateCAName.ReplaceAllString(detail, "${1}(name withheld)")
	return strconv.QuoteToASCII(firstRunes(detail, maxDetailRunes))
}

func firstRunes(s string, n int) string {
	runesSeen := 0
	for runeStart := range s {
		if runesSeen == n {
			return s[:runeStart]
		}
		runesSeen++
	}
	return s
}
