package cmd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
)

func TestDefaultServerName(t *testing.T) {
	tests := []struct {
		name          string
		remoteURL     string
		explicit      string
		want          string
		wantDefaulted bool
	}{
		{"IP remote, no override", "https://100.107.26.45:32123/", "", defaultC8sServerName, true},
		{"IPv6 remote, no override", "https://[2001:db8::1]:443/", "", defaultC8sServerName, true},
		{"DNS remote, no override", "https://api.example.com/v1/", "", "", false},
		{"IP remote, explicit override wins", "https://100.107.26.45:32123/", "lb.internal", "lb.internal", false},
		{"explicit IP override disables the default", "https://100.107.26.45:32123/", "100.107.26.45", "100.107.26.45", false},
		{"unparseable URL", "://bad", "", "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, defaulted := defaultServerName(tc.remoteURL, tc.explicit)
			if got != tc.want || defaulted != tc.wantDefaulted {
				t.Errorf("defaultServerName(%q, %q) = (%q, %v), want (%q, %v)",
					tc.remoteURL, tc.explicit, got, defaulted, tc.want, tc.wantDefaulted)
			}
		})
	}
}

func TestParseMinTCBFlag(t *testing.T) {
	got, err := parseMinTCBFlag("3, 0,8,209")
	if err != nil {
		t.Fatal(err)
	}
	if want := (config.TCBFloor{Bootloader: 3, TEE: 0, SNP: 8, Microcode: 209}); *got != want {
		t.Errorf("parseMinTCBFlag = %+v, want %+v", *got, want)
	}
	if got, err := parseMinTCBFlag(""); err != nil || got != nil {
		t.Errorf("empty --min-tcb = (%v, %v), want (nil, nil)", got, err)
	}
	// An all-zero floor gates nothing (every component is >= 0) but a non-nil
	// one reads as "a floor is set" at enforcement time, which rejects every
	// TDX remote as a cross-platform pin. It must come back as no floor.
	if got, err := parseMinTCBFlag("0,0,0,0"); err != nil || got != nil {
		t.Errorf("all-zero --min-tcb = (%v, %v), want (nil, nil)", got, err)
	}
	for _, bad := range []string{"3,0,8", "3,0,8,209,1", "3,0,8,256", "a,b,c,d", "3,,8,209"} {
		if _, err := parseMinTCBFlag(bad); err == nil {
			t.Errorf("parseMinTCBFlag(%q) accepted", bad)
		}
	}
}

func TestValidateImageManifestFlag(t *testing.T) {
	if stored, err := validateImageManifestFlag(""); err != nil || stored != "" {
		t.Errorf("empty flag = (%q, %v), want no-op", stored, err)
	}

	dir := t.TempDir()
	valid := filepath.Join(dir, "manifest.json")
	body := `{"mrtd":"` + strings.Repeat("1a", 48) + `","rtmr1":"` + strings.Repeat("2b", 48) + `","rtmr2":"` + strings.Repeat("3c", 48) + `"}`
	if err := os.WriteFile(valid, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	stored, err := validateImageManifestFlag(valid)
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(stored) {
		t.Errorf("stored path %q is not absolute", stored)
	}

	if _, err := validateImageManifestFlag(filepath.Join(dir, "absent.json")); err == nil {
		t.Error("missing manifest accepted")
	}
	partial := filepath.Join(dir, "partial.json")
	if err := os.WriteFile(partial, []byte(`{"mrtd":"`+strings.Repeat("1a", 48)+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := validateImageManifestFlag(partial); err == nil || !strings.Contains(err.Error(), `missing "rtmr1"`) {
		t.Errorf("partial manifest error = %v", err)
	}
}

// TestValidatePinModes covers the pin/mode guard: a pin stored on a remote no
// verifier will ever read looks configured and silently protects nothing, so
// it is refused at add time rather than at some later verification that never
// runs.
func TestValidatePinModes(t *testing.T) {
	flags := []string{"--measurements", "--image-manifest", "--expected-rtmr3", "--operator-pkey", "--rtmr", "--init-data", "--sandbox-id",
		"--workload", "--allowlist", "--component-set", "--min-tcb", "--tdx-tcb-status", "--route-digest", "--route-operator-key", "--routes-floor",
		"--pin-policy", "--sigstore-trusted-root", "--trust-operator", "--trust-operator-key"}
	all := make([]pinFlag, len(flags))
	for i, f := range flags {
		all[i] = pinFlag{f, "x"}
	}
	if err := validatePinModes(config.AttestEndpoint, all); err != nil {
		t.Fatalf("validatePinModes(attest-lb, every pin) = %v, want nil", err)
	}
	if err := validatePinModes(config.AttestNone, []pinFlag{{"--min-tcb", ""}}); err != nil {
		t.Fatalf("validatePinModes(no mode, no pins) = %v, want nil", err)
	}
	for _, mode := range []config.AttestMode{config.AttestNone, config.AttestTACert, config.AttestCDSCert} {
		for _, f := range flags {
			err := validatePinModes(mode, []pinFlag{{f, "x"}})
			if err == nil || !strings.Contains(err.Error(), f) {
				t.Errorf("validatePinModes(%q, %s) = %v, want an error naming %s", mode, f, err, f)
			}
		}
	}
}

func TestRemoteAddRefusesWorkloadPinsWithoutAttestLB(t *testing.T) {
	allowlist, err := filepath.Abs(filepath.Join("..", "internal", "verifier", "testdata", "componentsets", "allowlist.json"))
	if err != nil {
		t.Fatal(err)
	}
	pins := [][]string{
		{"--workload", "c8s-router"},
		{"--allowlist", allowlist},
	}
	modes := map[string][]string{
		"no mode": nil,
		"ta-cert": {"--mode", "ta-cert"},
	}
	for _, pin := range pins {
		for modeName, modeArgs := range modes {
			t.Run(pin[0]+" with "+modeName, func(t *testing.T) {
				t.Setenv("XDG_CONFIG_HOME", t.TempDir())
				cmd := newRemoteAddCmd("teerm")
				cmd.SetArgs(slices.Concat([]string{"127.0.0.1:8080", "https://lb.example"}, modeArgs, pin))
				cmd.SilenceUsage = true
				if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), pin[0]+" requires --mode attest-lb") {
					t.Fatalf("remote add %s with %s = %v, want it refused", pin[0], modeName, err)
				}
				cfg, err := config.Load()
				if err != nil {
					t.Fatal(err)
				}
				if len(cfg.Remotes) != 0 {
					t.Errorf("a refused remote was stored: %+v", cfg.Remotes)
				}
			})
		}
	}
}

// pflag takes a back-quoted word in a usage string as the name of the flag's value.
func TestServerNameHelpNamesItsValue(t *testing.T) {
	usages := newRemoteAddCmd("teerm").Flags().FlagUsages()
	if !strings.Contains(usages, "--server-name string ") {
		t.Errorf("--server-name help does not name its value \"string\":\n%s", usages)
	}
}

// TestValidateRTMR3Flag covers the copy-paste allowance: register pins are
// lifted out of terminal output, so surrounding whitespace is a typing artefact
// rather than a different value. The value stored is the trimmed one, and
// everything else stays as strict as the manifest parser.
func TestValidateRTMR3Flag(t *testing.T) {
	pin := strings.Repeat("4d", 48)
	for _, in := range []string{pin, " " + pin, pin + "\n", "\t" + pin + "  \n"} {
		got, err := validateRTMR3Flag(in)
		if err != nil {
			t.Fatalf("validateRTMR3Flag(%q) = %v", in, err)
		}
		if got != pin {
			t.Errorf("validateRTMR3Flag(%q) stored %q, want the trimmed pin", in, got)
		}
	}
	if got, err := validateRTMR3Flag("   "); err != nil || got != "" {
		t.Errorf("blank --expected-rtmr3 = (%q, %v), want no pin", got, err)
	}
	for _, bad := range []string{"aabb", strings.ToUpper(pin), strings.Repeat("zz", 48), "4d 4d"} {
		if _, err := validateRTMR3Flag(bad); err == nil {
			t.Errorf("validateRTMR3Flag(%q) accepted", bad)
		}
	}
}

// TestRemoteAddBlankRTMR3 checks that a whitespace-only --expected-rtmr3 is
// judged as the empty value it is stored as, not as an RTMR[3] seed.
func TestRemoteAddBlankRTMR3(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	manifest := filepath.Join(t.TempDir(), "manifest.json")
	body := `{"mrtd":"` + strings.Repeat("1a", 48) + `","rtmr1":"` + strings.Repeat("2b", 48) + `","rtmr2":"` + strings.Repeat("3c", 48) + `"}`
	if err := os.WriteFile(manifest, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := newRemoteAddCmd("teerm")
	cmd.SetArgs([]string{"127.0.0.1:8080", "https://lb.example", "--mode", "attest-lb", "--image-manifest", manifest,
		"--expected-rtmr3", "  ", "--pin-policy", "sha256:" + strings.Repeat("ab", 32)})
	cmd.SilenceUsage = true
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "require an RTMR[3] seed") {
		t.Errorf("remote add with a blank --expected-rtmr3 = %v, want the missing seed error", err)
	}
}

// TestRemoteAddMeasurementsLength checks that a --measurements entry that is
// not a SHA-384 digest is refused at add time rather than at first attest.
func TestRemoteAddMeasurementsLength(t *testing.T) {
	for _, tc := range []struct {
		name, entry, wantErr string
	}{
		{"sha-384", strings.Repeat("ab", 48), ""},
		{"raw", " " + strings.Repeat("AB", 48) + " ", ""},
		{"short", "deadbeef", "--measurements entry"},
		{"long", strings.Repeat("ab", 64), "--measurements entry"},
		{"empty", "", "--measurements or --image-manifest is required"},
		{"blank", " ", "--measurements entry"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("XDG_CONFIG_HOME", t.TempDir())
			cmd := newRemoteAddCmd("teerm")
			cmd.SetArgs([]string{"127.0.0.1:8080", "https://lb.example", "--mode", "attest-lb", "--measurements", tc.entry})
			cmd.SilenceUsage = true
			err := cmd.Execute()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("remote add --measurements %s = %v, want it accepted", tc.entry, err)
				}
				cfg, err := config.Load()
				if err != nil {
					t.Fatal(err)
				}
				if want := []string{strings.Repeat("ab", 48)}; !slices.Equal(cfg.Remotes[0].Measurements, want) {
					t.Fatalf("stored measurements = %q, want %q", cfg.Remotes[0].Measurements, want)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("remote add --measurements %s = %v, want an error containing %q", tc.entry, err, tc.wantErr)
			}
		})
	}
}

// TestReadRouteOperatorKeys checks that --route-operator-key stores one PEM
// block per key, read from every file, and refuses anything but public keys.
func TestReadRouteOperatorKeys(t *testing.T) {
	dir := t.TempDir()
	block := func(typ string, der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
	}
	var pubs []string
	var priv []byte
	for range 3 {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		pubs = append(pubs, block("PUBLIC KEY", der))
		if priv, err = x509.MarshalPKCS8PrivateKey(k); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	two := write("two.pub", pubs[0]+pubs[1])
	one := write("one.pub", pubs[2])
	got, err := readOperatorKeys("--route-operator-key", []string{two, one})
	if err != nil {
		t.Fatalf("readOperatorKeys() = %v", err)
	}
	if strings.Join(got, "") != strings.Join(pubs, "") {
		t.Errorf("readOperatorKeys() = %q, want %q", got, pubs)
	}
	for _, bad := range []string{write("private.pem", block("PRIVATE KEY", priv)), filepath.Join(dir, "missing.pub")} {
		if _, err := readOperatorKeys("--route-operator-key", []string{bad}); err == nil {
			t.Errorf("readOperatorKeys(%s) = nil, want error", filepath.Base(bad))
		}
	}
}

// TestRemoteAddOperatorPkeyVerifiesRoutes checks that --operator-pkey becomes
// the route operator key for a DNS remote with no other route check.
func TestRemoteAddOperatorPkeyVerifiesRoutes(t *testing.T) {
	dir := t.TempDir()
	manifest := filepath.Join(dir, "manifest.json")
	body := `{"mrtd":"` + strings.Repeat("1a", 48) + `","rtmr1":"` + strings.Repeat("2b", 48) + `","rtmr2":"` + strings.Repeat("3c", 48) + `"}`
	if err := os.WriteFile(manifest, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pub := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	keyFile := filepath.Join(dir, "operator.pub")
	if err := os.WriteFile(keyFile, []byte(pub), 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		remote string
		extra  []string
		want   []string
	}{
		{"DNS remote", "https://api.example.com/", nil, []string{pub}},
		{"IP remote", "https://192.0.2.1/", nil, nil},
		{"explicit route digest", "https://api.example.com/", []string{"--route-digest", strings.Repeat("ab", 32)}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("XDG_CONFIG_HOME", t.TempDir())
			cmd := newRemoteAddCmd("teerm")
			cmd.SetArgs(append([]string{"127.0.0.1:8080", tc.remote, "--mode", "attest-lb",
				"--image-manifest", manifest, "--operator-pkey", keyFile}, tc.extra...))
			cmd.SilenceUsage = true
			if err := cmd.Execute(); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.Load()
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.Remotes[0].RouteOperatorKeys; !slices.Equal(got, tc.want) {
				t.Errorf("route_operator_keys = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestRemoteAddWorkloadName checks that --workload is held to the
// workload-name grammar at add time.
func TestRemoteAddWorkloadName(t *testing.T) {
	longest := strings.Repeat("a", 63)
	for _, tc := range []struct {
		name, workload string
		refused        bool
	}{
		{"63 bytes", longest, false},
		{"64 bytes", longest + "a", true},
		{"leading dot", ".api", true},
		{"trailing newline", "api\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// os.UserConfigDir reads a different variable on each OS.
			dir := t.TempDir()
			t.Setenv("XDG_CONFIG_HOME", dir)
			t.Setenv("HOME", dir)
			t.Setenv("AppData", dir)
			cmd := newRemoteAddCmd("teerm")
			cmd.SetArgs([]string{"127.0.0.1:8080", "https://lb.example", "--mode", "attest-lb", "--measurements", strings.Repeat("ab", 48), "--workload", tc.workload})
			cmd.SilenceUsage = true
			err := cmd.Execute()
			if tc.refused {
				want := fmt.Sprintf("invalid --workload %q: want 1..63 bytes matching [A-Za-z0-9][A-Za-z0-9._-]*", tc.workload)
				if err == nil || err.Error() != want {
					t.Fatalf("remote add --workload %q = %v, want %s", tc.workload, err, want)
				}
				return
			}
			if err != nil {
				t.Fatalf("remote add --workload %q = %v, want it accepted", tc.workload, err)
			}
			cfg, err := config.Load()
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.Remotes[0].WorkloadName; got != tc.workload {
				t.Errorf("stored workload name = %q, want %q", got, tc.workload)
			}
		})
	}
}

// TestRemoteAddComponentSet checks that --component-set is validated at add
// time, round-trips through the config file, and that --workload resolves an
// entry of a component set in --allowlist.
func TestRemoteAddComponentSet(t *testing.T) {
	allowlist, err := filepath.Abs(filepath.Join("..", "internal", "verifier", "testdata", "componentsets", "allowlist.json"))
	if err != nil {
		t.Fatal(err)
	}
	digest := "sha256:63dcd44e147cb37434493fb57de8ec0aaa05aa3c9bf3c63d2bf42ae259a2905d"
	for _, tc := range []struct {
		name    string
		args    []string
		want    []string
		wantErr string
	}{
		{"version", []string{"--component-set", "0.43.0"}, []string{"0.43.0"}, ""},
		{"version and digest, repeated", []string{"--component-set", "0.43.0@" + digest, "--component-set", "0.42.1"}, []string{"0.43.0@" + digest, "0.42.1"}, ""},
		{"component entry as workload", []string{"--component-set", "0.43.0", "--workload", "c8s-router", "--allowlist", allowlist}, []string{"0.43.0"}, ""},
		{"unknown workload", []string{"--workload", "c8s-nothing", "--allowlist", allowlist}, nil, "does not contain workload"},
		{"two-part version", []string{"--component-set", "0.43"}, nil, "--component-set"},
		{"upper-case digest", []string{"--component-set", "0.43.0@" + strings.ToUpper(digest)}, nil, "--component-set"},
		{"short digest", []string{"--component-set", "0.43.0@sha256:abcd"}, nil, "--component-set"},
		{"sha384 digest", []string{"--component-set", "0.43.0@sha384:" + strings.Repeat("ab", 48)}, nil, "--component-set"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("XDG_CONFIG_HOME", t.TempDir())
			cmd := newRemoteAddCmd("teerm")
			cmd.SetArgs(append([]string{"127.0.0.1:8080", "https://lb.example", "--mode", "attest-lb", "--measurements", strings.Repeat("ab", 48)}, tc.args...))
			cmd.SilenceUsage = true
			err := cmd.Execute()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("remote add %v = %v, want an error containing %q", tc.args, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("remote add %v = %v, want it accepted", tc.args, err)
			}
			cfg, err := config.Load()
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.Remotes[0].ComponentSets; !slices.Equal(got, tc.want) {
				t.Errorf("component_set = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestRemoteAddReleaseSeed checks that a seed: --pin-policy is verified at add
// time and stored with absolute paths.
func TestRemoteAddReleaseSeed(t *testing.T) {
	const (
		statement   = "../internal/release/testdata/v0.108.0/release-statement.json"
		trustedRoot = "../internal/release/testdata/trusted_root.json"
	)
	manifest := filepath.Join(t.TempDir(), "manifest.json")
	body := `{"mrtd":"` + strings.Repeat("1a", 48) + `","rtmr1":"` + strings.Repeat("2b", 48) + `","rtmr2":"` + strings.Repeat("3c", 48) + `"}`
	if err := os.WriteFile(manifest, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	absStatement, err := filepath.Abs(statement)
	if err != nil {
		t.Fatal(err)
	}
	absRoot, err := filepath.Abs(trustedRoot)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		extra   []string
		wantErr string
	}{
		{name: "verified seed", extra: []string{"--pin-policy", "seed:" + statement + ":tdx", "--sigstore-trusted-root", trustedRoot}},
		{name: "no trusted root", extra: []string{"--pin-policy", "seed:" + statement + ":tdx"}, wantErr: "requires --sigstore-trusted-root"},
		{name: "seed not downloaded", extra: []string{"--pin-policy", "seed:" + statement + ":sev-snp", "--sigstore-trusted-root", trustedRoot}, wantErr: "read allowlist seed"},
		{name: "trusted root alone", extra: []string{"--pin-policy", "sha256:" + strings.Repeat("ab", 32), "--sigstore-trusted-root", trustedRoot}, wantErr: "requires a seed:"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("XDG_CONFIG_HOME", t.TempDir())
			cmd := newRemoteAddCmd("teerm")
			cmd.SetArgs(append([]string{"127.0.0.1:8080", "https://192.0.2.1/", "--mode", "attest-lb",
				"--image-manifest", manifest, "--expected-rtmr3", strings.Repeat("ab", 48)}, tc.extra...))
			cmd.SilenceUsage = true
			err := cmd.Execute()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("remote add %q = %v, want an error containing %q", tc.extra, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("remote add %q = %v", tc.extra, err)
			}
			cfg, err := config.Load()
			if err != nil {
				t.Fatal(err)
			}
			r := cfg.Remotes[0]
			if want := []string{"seed:" + absStatement + ":tdx"}; !slices.Equal(r.PinnedPolicies, want) {
				t.Errorf("pinned_policies = %q, want %q", r.PinnedPolicies, want)
			}
			if r.SigstoreTrustedRoot != absRoot {
				t.Errorf("sigstore_trusted_root = %q, want %q", r.SigstoreTrustedRoot, absRoot)
			}
		})
	}
}

func TestRemoteAddAllowedHostsAndOrigins(t *testing.T) {
	for _, tc := range []struct {
		name        string
		args        []string
		wantHosts   []string
		wantOrigins []string
		wantErr     string
	}{
		{"neither", nil, nil, nil, ""},
		{"a host and an origin", []string{"--allow-host", "host.docker.internal", "--allow-origin", "http://localhost:3000"}, []string{"host.docker.internal"}, []string{"http://localhost:3000"}, ""},
		{"comma-separated and repeated", []string{"--allow-host", "host.docker.internal,teerminator", "--allow-origin", "http://localhost:3000", "--allow-origin", "app://obsidian.md"}, []string{"host.docker.internal", "teerminator"}, []string{"http://localhost:3000", "app://obsidian.md"}, ""},
		{"a host with a port", []string{"--allow-host", "host.docker.internal:8080"}, nil, nil, "--allow-host"},
		{"a wildcard host beside a good one", []string{"--allow-host", "host.docker.internal,*.internal"}, nil, nil, "--allow-host"},
		{"the origin of a page with none of its own", []string{"--allow-origin", "null"}, nil, nil, "--allow-origin"},
		{"an origin with a path", []string{"--allow-origin", "http://localhost:3000/"}, nil, nil, "--allow-origin"},
		{"a plain http origin on another machine", []string{"--allow-origin", "http://chat.example"}, nil, nil, "--allow-origin"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("XDG_CONFIG_HOME", t.TempDir())
			cmd := newRemoteAddCmd("teerm")
			cmd.SetArgs(append([]string{"127.0.0.1:8080", "https://lb.example"}, tc.args...))
			cmd.SilenceUsage = true
			err := cmd.Execute()
			cfg, loadErr := config.Load()
			if loadErr != nil {
				t.Fatal(loadErr)
			}
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("remote add %v = %v, want an error containing %q", tc.args, err, tc.wantErr)
				}
				if len(cfg.Remotes) != 0 {
					t.Fatalf("remote add %v stored %d remotes, want none", tc.args, len(cfg.Remotes))
				}
				return
			}
			if err != nil {
				t.Fatalf("remote add %v = %v, want it accepted", tc.args, err)
			}
			if len(cfg.Remotes) != 1 {
				t.Fatalf("remote add %v stored %d remotes, want one", tc.args, len(cfg.Remotes))
			}
			if got := cfg.Remotes[0].AllowedHosts; !slices.Equal(got, tc.wantHosts) {
				t.Errorf("allowed_hosts = %q, want %q", got, tc.wantHosts)
			}
			if got := cfg.Remotes[0].AllowedOrigins; !slices.Equal(got, tc.wantOrigins) {
				t.Errorf("allowed_origins = %q, want %q", got, tc.wantOrigins)
			}
		})
	}
}
