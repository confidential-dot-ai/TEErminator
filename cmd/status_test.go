package cmd

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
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
			// os.UserConfigDir reads XDG_CONFIG_HOME on Linux, HOME on macOS
			// and AppData on Windows.
			dir := t.TempDir()
			t.Setenv("XDG_CONFIG_HOME", dir)
			t.Setenv("HOME", dir)
			t.Setenv("AppData", dir)
			if err := (&config.Config{Remotes: tc.remotes}).Save(); err != nil {
				t.Fatal(err)
			}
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

func TestStatusKeepsALocalKeyRotatedWhileItChecks(t *testing.T) {
	useTempConfigDir(t)
	rotated := strings.Repeat("ab", 32)
	backend := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		cfg, err := config.Load()
		if err != nil {
			t.Error(err)
			return
		}
		cfg.Remotes[0].LocalKey = rotated
		if err := cfg.Save(); err != nil {
			t.Error(err)
		}
	}))
	defer backend.Close()
	if err := (&config.Config{Remotes: []config.Remote{{Local: "127.0.0.1:8080", Remote: backend.URL, Token: "stored-token", LocalKey: "old-key"}}}).Save(); err != nil {
		t.Fatal(err)
	}

	cmd := newStatusCmd()
	cmd.SetArgs([]string{"--timeout", "5s"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if got := storedRemote(t); got.LocalKey != rotated || got.Status != config.StatusUntrusted {
		t.Errorf("after status, the remote has local key %q and status %s, want the rotated key and %s", got.LocalKey, got.Status, config.StatusUntrusted)
	}
}

func TestStatusLeavesARemoteReplacedWhileItChecks(t *testing.T) {
	useTempConfigDir(t)
	backend := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		replaced := &config.Config{Remotes: []config.Remote{{Local: "127.0.0.1:8080", Remote: "https://other.example", Status: config.StatusUnknown}}}
		if err := replaced.Save(); err != nil {
			t.Error(err)
		}
	}))
	defer backend.Close()
	if err := (&config.Config{Remotes: []config.Remote{{Local: "127.0.0.1:8080", Remote: backend.URL}}}).Save(); err != nil {
		t.Fatal(err)
	}

	cmd := newStatusCmd()
	cmd.SetArgs([]string{"--timeout", "5s"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if got := storedRemote(t); got.Remote != "https://other.example" || got.Status != config.StatusUnknown {
		t.Errorf("after status, the remote is %s with status %s, want the replacement with status %s", got.Remote, got.Status, config.StatusUnknown)
	}
}
