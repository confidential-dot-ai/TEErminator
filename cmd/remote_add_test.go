package cmd

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
)

// useTempConfigDir points the config file at a temporary directory and
// returns its path. os.UserConfigDir reads a different variable on each OS.
func useTempConfigDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
	t.Setenv("AppData", dir)
	path, err := config.Path()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(path, dir) {
		t.Fatalf("config path %s is outside the temporary directory %s", path, dir)
	}
	return path
}

func publicKeyPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// pinFiles are the files `remote add` flags name, written to the working
// directory so that a flag can name one by a relative path.
type pinFiles struct {
	dir                 string
	launchKey, routeKey string
	// trust.pub and cluster.pub each hold two keys; the config stores one
	// entry per key.
	trustKeys, clusterKeys []string
}

func writePinFiles(t *testing.T) pinFiles {
	t.Helper()
	allowlist, err := os.ReadFile(filepath.Join("..", "internal", "verifier", "testdata", "componentsets", "allowlist.json"))
	if err != nil {
		t.Fatal(err)
	}
	f := pinFiles{
		dir:         t.TempDir(),
		launchKey:   publicKeyPEM(t),
		routeKey:    publicKeyPEM(t),
		trustKeys:   []string{publicKeyPEM(t), publicKeyPEM(t)},
		clusterKeys: []string{publicKeyPEM(t), publicKeyPEM(t)},
	}
	mrtd, rtmr1, rtmr2 := strings.Repeat("1a", 48), strings.Repeat("2b", 48), strings.Repeat("3c", 48)
	for name, content := range map[string]string{
		"manifest.json":  `{"mrtd":"` + mrtd + `","rtmr1":"` + rtmr1 + `","rtmr2":"` + rtmr2 + `"}`,
		"ta-images.json": `{"schema_version":"1","tee":"tdx","measurements":[{"name":"ta","mrtd":"` + mrtd + `","rtmr":[null,"` + rtmr1 + `","` + rtmr2 + `",null]}]}`,
		"allowlist.json": string(allowlist),
		"policy.json":    string(allowlist),
		"launch.pub":     f.launchKey,
		"route.pub":      f.routeKey,
		"trust.pub":      strings.Join(f.trustKeys, ""),
		"cluster.pub":    strings.Join(f.clusterKeys, ""),
	} {
		if err := os.WriteFile(filepath.Join(f.dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(f.dir)
	return f
}

func (f pinFiles) abs(name string) string { return filepath.Join(f.dir, name) }

// configAsWritten decodes the config file as it is on disk; config.Load
// rewrites a legacy mode while it reads.
func configAsWritten(t *testing.T, path string) config.Config {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg config.Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func remoteAdd(args ...string) error {
	cmd := newRemoteAddCmd("teerm")
	cmd.SetArgs(args)
	cmd.SilenceUsage = true
	return cmd.Execute()
}

// TestRemoteAddStoresRemote checks every field of the remote `remote add`
// writes to the config file, for each kind of remote the pin rules allow.
// TestRemoteAddReleaseSeed checks a release-seed pin and its trusted root.
func TestRemoteAddStoresRemote(t *testing.T) {
	files := writePinFiles(t)
	sha256Hex := func(b string) string { return strings.Repeat(b, 32) }
	sha384Hex := func(b string) string { return strings.Repeat(b, 48) }
	for _, tc := range []struct {
		name string
		args []string
		want config.Remote
	}{
		{
			name: "TDX image manifest, launch key, pinned policies, signed routes",
			args: []string{"127.0.0.1:8081", "https://api.example.com/", "--mode", "attest-lb",
				"--image-manifest", "manifest.json", "--operator-pkey", "launch.pub",
				"--pin-policy", "sha256:" + sha256Hex("ab"), "--pin-policy", "policy.json",
				"--route-operator-key", "route.pub", "--routes-floor", "7:" + sha256Hex("ef"),
				"--workload", "c8s-router", "--allowlist", "allowlist.json", "--component-set", "0.43.0",
				"--init-data", sha256Hex("cd"), "--sandbox-id", "sandbox-1", "--tdx-tcb-status", "UpToDate,SWHardeningNeeded",
				"--discovery-url", "https://ta.example", "--server-name", "lb.internal", "--allow-partial",
				"--allow-host", "host.docker.internal", "--allow-origin", "http://localhost:3000"},
			want: config.Remote{
				Local: "127.0.0.1:8081", Remote: "https://api.example.com/", Auth: config.AuthNone, Status: config.StatusUnknown,
				Mode:              config.AttestEndpoint,
				ImageManifestPath: files.abs("manifest.json"), OperatorPubkeyPath: files.abs("launch.pub"),
				PinnedPolicies:    []string{"sha256:" + sha256Hex("ab"), files.abs("policy.json")},
				RouteOperatorKeys: []string{files.routeKey}, RouteFloor: "7:" + sha256Hex("ef"),
				WorkloadName: "c8s-router", AllowlistPath: files.abs("allowlist.json"), ComponentSets: []string{"0.43.0"},
				InitDataDigest: sha256Hex("cd"), SandboxID: "sandbox-1", TDXTCBStatus: []string{"UpToDate", "SWHardeningNeeded"},
				DiscoveryURL: "https://ta.example", ServerName: "lb.internal", AllowPartial: true,
				AllowedHosts: []string{"host.docker.internal"}, AllowedOrigins: []string{"http://localhost:3000"},
			},
		},
		{
			name: "TDX image manifest, RTMR[3] seed, trusted operator, route digests, IP remote",
			args: []string{"127.0.0.1:8082", "https://192.0.2.1/", "--mode", "attest-lb",
				"--image-manifest", "manifest.json", "--expected-rtmr3", " " + sha384Hex("ab") + " ",
				"--trust-operator", "--trust-operator-key", "trust.pub",
				"--route-digest", sha256Hex("01") + "," + sha256Hex("02")},
			want: config.Remote{
				Local: "127.0.0.1:8082", Remote: "https://192.0.2.1/", Auth: config.AuthNone, Status: config.StatusUnknown,
				Mode:              config.AttestEndpoint,
				ImageManifestPath: files.abs("manifest.json"), ExpectedRTMR3: sha384Hex("ab"),
				TrustOperator: true, TrustOperatorKeys: files.trustKeys,
				RouteDigests: []string{sha256Hex("01"), sha256Hex("02")},
				ServerName:   defaultC8sServerName,
			},
		},
		{
			name: "TDX image pinned by hand, legacy mode spelling",
			args: []string{"127.0.0.1:8083", "https://lb.example", "--mode", "attest",
				"--measurements", " " + sha384Hex("AB") + " ", "--rtmr", "1=" + sha384Hex("2b"), "--rtmr", "2=" + sha384Hex("3c")},
			want: config.Remote{
				Local: "127.0.0.1:8083", Remote: "https://lb.example", Auth: config.AuthNone, Status: config.StatusUnknown,
				Mode:         config.AttestEndpoint,
				Measurements: []string{sha384Hex("ab")}, RTMRs: []string{"1=" + sha384Hex("2b"), "2=" + sha384Hex("3c")},
			},
		},
		{
			name: "SNP launch digest and TCB floor",
			args: []string{"127.0.0.1:8084", "https://lb.example", "--mode", "attest-lb",
				"--measurements", sha384Hex("ab"), "--min-tcb", "1,2,3,4"},
			want: config.Remote{
				Local: "127.0.0.1:8084", Remote: "https://lb.example", Auth: config.AuthNone, Status: config.StatusUnknown,
				Mode:         config.AttestEndpoint,
				Measurements: []string{sha384Hex("ab")}, MinTCB: &config.TCBFloor{Bootloader: 1, TEE: 2, SNP: 3, Microcode: 4},
			},
		},
		{
			name: "Trust Authority images, an all-zero TCB floor is stored as no floor",
			args: []string{"127.0.0.1:8085", "https://lb.example", "--mode", "attest-lb",
				"--ta-images", "ta-images.json", "--operator-keys", "cluster.pub", "--min-tcb", "0,0,0,0"},
			want: config.Remote{
				Local: "127.0.0.1:8085", Remote: "https://lb.example", Auth: config.AuthNone, Status: config.StatusUnknown,
				Mode:     config.AttestEndpoint,
				TAImages: files.abs("ta-images.json"), OperatorKeys: files.clusterKeys,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			configPath := useTempConfigDir(t)
			if err := remoteAdd(tc.args...); err != nil {
				t.Fatalf("remote add %q = %v", tc.args, err)
			}
			stored := configAsWritten(t, configPath)
			if len(stored.Remotes) != 1 || !reflect.DeepEqual(stored.Remotes[0], tc.want) {
				t.Errorf("stored remotes = %+v\nwant one remote %+v", stored.Remotes, tc.want)
			}
		})
	}
}

// TestRemoteAddRefusesPinCombination checks that `remote add` refuses a remote
// that breaks a pin rule, and leaves the stored config as it was.
func TestRemoteAddRefusesPinCombination(t *testing.T) {
	writePinFiles(t)
	rtmr3 := strings.Repeat("ab", 48)
	for _, tc := range []struct {
		name    string
		pins    []string
		wantErr string
	}{
		{
			name:    "allowlist file beside Trust Authority images",
			pins:    []string{"--ta-images", "ta-images.json", "--operator-keys", "cluster.pub", "--allowlist", "allowlist.json"},
			wantErr: "--allowlist cannot be combined with --ta-images",
		},
		{
			name:    "pinned policy list beside a trusted operator",
			pins:    []string{"--image-manifest", "manifest.json", "--expected-rtmr3", rtmr3, "--pin-policy", "policy.json", "--trust-operator", "--trust-operator-key", "trust.pub"},
			wantErr: "--pin-policy and --trust-operator are mutually exclusive",
		},
		{
			name:    "trusted operator switch without its key",
			pins:    []string{"--image-manifest", "manifest.json", "--expected-rtmr3", rtmr3, "--trust-operator"},
			wantErr: "--trust-operator requires --trust-operator-key",
		},
		{
			name:    "SNP TCB floor beside Trust Authority images",
			pins:    []string{"--ta-images", "ta-images.json", "--operator-keys", "cluster.pub", "--min-tcb", "1,0,0,0"},
			wantErr: "--min-tcb cannot be combined with --ta-images",
		},
		{
			name:    "allowed host with trailing dot leaves config untouched",
			pins:    []string{"--measurements", rtmr3, "--allow-host", "host.docker.internal."},
			wantErr: "--allow-host",
		},
		{
			name:    "plain http allowed origin on another machine leaves config untouched",
			pins:    []string{"--measurements", rtmr3, "--allow-origin", "http://chat.example"},
			wantErr: "--allow-origin",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			configPath := useTempConfigDir(t)
			if err := remoteAdd("127.0.0.1:8079", "https://lb.example", "--mode", "attest-lb", "--measurements", strings.Repeat("ab", 48)); err != nil {
				t.Fatalf("adding the remote the config already holds = %v", err)
			}
			before, err := os.ReadFile(configPath)
			if err != nil {
				t.Fatal(err)
			}
			args := append([]string{"127.0.0.1:8080", "https://lb.example", "--mode", "attest-lb"}, tc.pins...)
			if err := remoteAdd(args...); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("remote add %q = %v, want an error containing %q", tc.pins, err, tc.wantErr)
			}
			after, err := os.ReadFile(configPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(after, before) {
				t.Errorf("a refused add changed the config file to\n%s\nfrom\n%s", after, before)
			}
		})
	}
}
