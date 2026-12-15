package cmd

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
)

func TestRemoteAddRefusesANonLoopbackAddressUnlessAllowed(t *testing.T) {
	for _, tc := range []struct {
		name      string
		args      []string
		wantAdded bool
	}{
		{"loopback", []string{"127.0.0.1:8080", "https://lb.example"}, true},
		{"localhost", []string{"localhost:8080", "https://lb.example"}, true},
		{"every interface", []string{"0.0.0.0:8080", "https://lb.example"}, false},
		{"no host", []string{":8080", "https://lb.example"}, false},
		{"every interface, allowed", []string{"0.0.0.0:8080", "https://lb.example", "--allow-non-loopback"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useTempConfigDir(t)
			cmd := newRemoteAddCmd("teerm")
			cmd.SilenceUsage, cmd.SilenceErrors = true, true
			_, err := run(t, cmd, tc.args...)
			if added := err == nil; added != tc.wantAdded {
				t.Fatalf("remote add %q = %v, want added %v", tc.args, err, tc.wantAdded)
			}
			if !tc.wantAdded && !strings.Contains(err.Error(), "--allow-non-loopback") {
				t.Errorf("remote add %q = %v, want an error that names --allow-non-loopback", tc.args, err)
			}
		})
	}
}

func TestStartServesANonLoopbackAddressOnlyWhenAllowed(t *testing.T) {
	useTempConfigDir(t)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer backend.Close()
	_, port, err := net.SplitHostPort(freeAddr(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := (&config.Config{Remotes: []config.Remote{{Local: "0.0.0.0:" + port, Remote: backend.URL}}}).Save(); err != nil {
		t.Fatal(err)
	}

	start := newStartCmd("teerm", StartOptions{Out: io.Discard})
	start.SilenceUsage, start.SilenceErrors = true, true
	start.SetArgs(nil)
	if err := start.ExecuteContext(t.Context()); err == nil || !strings.Contains(err.Error(), "--allow-non-loopback") {
		t.Fatalf("start with a remote on 0.0.0.0 = %v, want an error that names --allow-non-loopback", err)
	}

	ctx, stop := context.WithCancel(t.Context())
	stopped := make(chan error, 1)
	start = newStartCmd("teerm", StartOptions{Out: io.Discard})
	start.SilenceUsage, start.SilenceErrors = true, true
	start.SetArgs([]string{"--allow-non-loopback"})
	go func() { stopped <- start.ExecuteContext(ctx) }()
	waitForBody(t, "http://127.0.0.1:"+port, "ok")
	stop()
	if err := <-stopped; err != nil {
		t.Errorf("start --allow-non-loopback = %v, want it to serve until stopped", err)
	}
}
