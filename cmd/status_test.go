package cmd

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
	"github.com/confidential-dot-ai/TEErminator/internal/proxy"
)

func TestStatusExitCode(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer ts.Close()
	reachable := config.Remote{Local: "127.0.0.1:8080", Remote: ts.URL + "/"}
	broken := config.Remote{Local: "127.0.0.1:8081", Remote: "://bad"}

	tests := []struct {
		name    string
		remotes []config.Remote
		wantErr string
	}{
		{"no remote Failed", []config.Remote{reachable}, ""},
		{"one remote Failed", []config.Remote{reachable, broken}, "1 of 2 remotes Failed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			useConfig(t, tc.remotes)
			cmd := newStatusCmd()
			cmd.SetArgs([]string{"--timeout", "5s"})
			err := cmd.Execute()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("status = %v, want a zero exit", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("status = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func useConfig(t *testing.T, remotes []config.Remote) {
	t.Helper()
	// os.UserConfigDir reads XDG_CONFIG_HOME on Linux, HOME on macOS
	// and AppData on Windows.
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
	t.Setenv("AppData", dir)
	if err := (&config.Config{Remotes: remotes}).Save(); err != nil {
		t.Fatal(err)
	}
}

func runStatus(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	cmd := newStatusCmd()
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(append([]string{"--timeout", "5s"}, args...))
	err := cmd.Execute()
	return out.String(), err
}

func TestStatusJSONPerVerdict(t *testing.T) {
	attested := config.Remote{Local: "127.0.0.1:8080", Remote: "https://a.example/", Mode: config.AttestEndpoint}
	accepted := attested
	accepted.AllowPartial = true
	unattested := config.Remote{Local: "127.0.0.1:8081", Remote: "https://b.example/"}

	tests := []struct {
		name     string
		status   config.TrustStatus
		remote   config.Remote
		wantJSON string
		wantErr  string
	}{
		{"Verified", config.StatusVerified, attested, `[{"local":"127.0.0.1:8080","remote":"https://a.example/","mode":"attest-lb","status":"Verified","detail":"why","warning":"caveat"}]`, ""},
		{"Partial refused", config.StatusPartial, attested, `[{"local":"127.0.0.1:8080","remote":"https://a.example/","mode":"attest-lb","status":"Partial","detail":"why","warning":"caveat"}]`, "0 of 1 remotes Failed, 1 Partial"},
		{"Partial allowed", config.StatusPartial, accepted, `[{"local":"127.0.0.1:8080","remote":"https://a.example/","mode":"attest-lb","status":"Partial","detail":"why","warning":"caveat"}]`, ""},
		{"Untrusted", config.StatusUntrusted, unattested, `[{"local":"127.0.0.1:8081","remote":"https://b.example/","mode":"None","status":"Untrusted","detail":"why","warning":"caveat"}]`, ""},
		{"Failed", config.StatusFailed, unattested, `[{"local":"127.0.0.1:8081","remote":"https://b.example/","mode":"None","status":"Failed","detail":"why","warning":"caveat"}]`, "1 of 1 remotes Failed"},
		{"Unknown", config.StatusUnknown, unattested, `[{"local":"127.0.0.1:8081","remote":"https://b.example/","mode":"None","status":"Unknown","detail":"why","warning":"caveat"}]`, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			remotes := []config.Remote{tc.remote}
			results := []proxy.CheckResult{{Status: tc.status, Detail: "why", Warning: "caveat"}}
			var out bytes.Buffer
			if err := printStatusJSON(&out, remotes, results); err != nil {
				t.Fatal(err)
			}
			if got := out.String(); got != tc.wantJSON+"\n" {
				t.Errorf("JSON = %s, want %s", got, tc.wantJSON)
			}
			err := unusableRemotesError(remotes, results)
			if tc.wantErr == "" && err != nil {
				t.Errorf("exit error = %v, want none", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("exit error = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestStatusJSONCommand(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer ts.Close()
	useConfig(t, []config.Remote{
		{Local: "127.0.0.1:8080", Remote: ts.URL + "/"},
		{Local: "127.0.0.1:8081", Remote: "://bad"},
	})

	out, err := runStatus(t, "--json")
	if err == nil || !strings.Contains(err.Error(), "1 of 2 remotes Failed") {
		t.Fatalf("status --json = %v, want the Failed exit", err)
	}
	var got []checkedRemote
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("output %q does not parse: %v", out, err)
	}
	if len(got) != 2 || got[0].Status != config.StatusUntrusted || got[1].Status != config.StatusFailed {
		t.Fatalf("remotes = %+v, want Untrusted then Failed", got)
	}
}

func TestStatusJSONWithoutRemotes(t *testing.T) {
	useConfig(t, nil)
	out, err := runStatus(t, "--json")
	if err != nil || out != "[]\n" {
		t.Fatalf("status --json = %q, %v; want [] and a zero exit", out, err)
	}
}

func TestStatusTableUnchanged(t *testing.T) {
	remotes := []config.Remote{
		{Local: "127.0.0.1:8080", Remote: "https://a.example/", Auth: config.AuthToken},
		{Local: "127.0.0.1:14323", Remote: "https://b.example/", Auth: config.AuthNone, Mode: config.AttestEndpoint},
	}
	results := []proxy.CheckResult{
		{Status: config.StatusUntrusted},
		{Status: config.StatusVerified, Detail: "measurement abc"},
	}
	want := "" +
		"Local            Remote              Auth   Mode       Status\n" +
		"127.0.0.1:8080   https://a.example/  Token  None       Untrusted\n" +
		"127.0.0.1:14323  https://b.example/  None   attest-lb  Verified\n" +
		"\n" +
		"127.0.0.1:14323: measurement abc\n"
	var out bytes.Buffer
	if err := printStatusTable(&out, remotes, results); err != nil {
		t.Fatal(err)
	}
	if out.String() != want {
		t.Fatalf("table =\n%s\nwant\n%s", out.String(), want)
	}
}

func TestStatusWithoutRemotes(t *testing.T) {
	useConfig(t, nil)
	out, err := runStatus(t)
	if err != nil || out != "No remotes configured.\n" {
		t.Fatalf("status = %q, %v; want the no-remotes line and a zero exit", out, err)
	}
}
