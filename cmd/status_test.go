package cmd

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
	"github.com/spf13/cobra"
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

func printedToStdout(t *testing.T, run func()) string {
	t.Helper()
	printed, pipe, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	realStdout := os.Stdout
	os.Stdout = pipe
	run()
	os.Stdout = realStdout
	// Closing the write end lets ReadAll return.
	if err := pipe.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(printed)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// printable is the form of the remote's URL that may be printed.
func remoteWithURLCredentials(t *testing.T, local string) (remote config.Remote, printable string) {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(ts.Close)
	withCredentials, err := url.Parse(ts.URL + "/v1?key=query-secret")
	if err != nil {
		t.Fatal(err)
	}
	withCredentials.User = url.UserPassword("user", "userinfo-secret")
	return config.Remote{Local: local, Remote: withCredentials.String()}, ts.URL + "/v1"
}

func assertNamesRemoteWithoutCredentials(t *testing.T, what, output, printable string) {
	t.Helper()
	if !strings.Contains(output, printable) {
		t.Errorf("%s does not name the remote as %s:\n%s", what, printable, output)
	}
	for _, credential := range []string{"userinfo-secret", "query-secret"} {
		if strings.Contains(output, credential) {
			t.Errorf("%s repeats %q from the remote URL:\n%s", what, credential, output)
		}
	}
}

func TestStatusAndRemoteLsPrintNoURLCredentials(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
	t.Setenv("AppData", dir)
	remote, printable := remoteWithURLCredentials(t, "127.0.0.1:8080")
	if err := (&config.Config{Remotes: []config.Remote{remote}}).Save(); err != nil {
		t.Fatal(err)
	}
	for name, command := range map[string]*cobra.Command{"status": newStatusCmd(), "remote ls": newRemoteLsCmd()} {
		command.SetArgs(nil)
		output := printedToStdout(t, func() {
			if err := command.Execute(); err != nil {
				t.Errorf("%s = %v", name, err)
			}
		})
		assertNamesRemoteWithoutCredentials(t, name, output, printable)
	}
}

func TestDaemonPrintsNoURLCredentials(t *testing.T) {
	var out bytes.Buffer
	d := &daemon{reattest: time.Minute, out: &out, tunnels: make(map[string]runningTunnel)}
	defer d.stopAll()
	remote, printable := remoteWithURLCredentials(t, freeAddr(t))

	started := &config.Config{Remotes: []config.Remote{remote}}
	if err := d.reconcile(t.Context(), started); err != nil {
		t.Fatal(err)
	}
	assertNamesRemoteWithoutCredentials(t, "the Listening line", out.String(), "Listening on "+remote.Local+" -> "+printable)

	out.Reset()
	removed := &config.Config{}
	if err := d.reconcile(t.Context(), removed); err != nil {
		t.Fatal(err)
	}
	assertNamesRemoteWithoutCredentials(t, "the Stopped line", out.String(), "Stopped "+remote.Local+" -> "+printable)

	remote.Mode = "unknown-mode"
	cannotStart := &config.Config{Remotes: []config.Remote{remote}}
	err := d.reconcile(t.Context(), cannotStart)
	if err == nil {
		t.Fatal("a remote with an unknown mode started")
	}
	assertNamesRemoteWithoutCredentials(t, "the start error", err.Error(), remote.Local+" -> "+printable)
}

func TestRemoteAddRefusesURLsItCannotUse(t *testing.T) {
	for name, tc := range map[string]struct{ remoteURL, wantErr string }{
		"userinfo":  {"https://user:userinfo-secret@lb.example", "carries a user or password"},
		"malformed": {"https://user:hunter/two@lb.example", "invalid <remote-url>: malformed URL"},
		"no scheme": {"lb.example/v1", "needs an http or https scheme and a host"},
		"no host":   {"https:///v1", "needs an http or https scheme and a host"},
		"port only": {"https://:443/v1", "needs an http or https scheme and a host"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("XDG_CONFIG_HOME", t.TempDir())
			cmd := newRemoteAddCmd("teerm")
			cmd.SetArgs([]string{"127.0.0.1:8080", tc.remoteURL})
			cmd.SilenceUsage = true
			err := cmd.Execute()
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("remote add %s = %v, want an error containing %q", name, err, tc.wantErr)
			}
			for _, secret := range []string{"userinfo-secret", "hunter", "two"} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("the error repeats %q from the URL: %v", secret, err)
				}
			}
		})
	}
}

func TestRemoteAddPrintsNoURLQuery(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	cmd := newRemoteAddCmd("teerm")
	cmd.SetArgs([]string{"127.0.0.1:8080", "https://lb.example/v1?key=query-secret"})
	output := printedToStdout(t, func() {
		if err := cmd.Execute(); err != nil {
			t.Errorf("remote add = %v", err)
		}
	})
	assertNamesRemoteWithoutCredentials(t, "remote add", output, "Added 127.0.0.1:8080 -> https://lb.example/v1")
}
