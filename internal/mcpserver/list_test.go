package mcpserver

import (
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
)

// withheldKeys are the config keys of a remote that pins never carry: they are
// reported in their own fields, or can hold secret material.
var withheldKeys = []string{
	"local", "remote", "auth", "status", "token", "mode", "discovery_url", "pin", "init_data",
}

func TestListRemotes(t *testing.T) {
	ts, _ := countingTLSServer(t, okHandler)
	ca := trustedCert(ts)
	fingerprint, err := config.CertFingerprint([]byte(ca.PEM))
	if err != nil {
		t.Fatal(err)
	}
	writeConfig(t, config.Config{
		Remotes: []config.Remote{
			{
				Local:        "127.0.0.1:8080",
				Remote:       "https://user:pass@127.0.0.1:8443/v1/?key=q#f",
				Auth:         config.AuthToken,
				Status:       config.StatusVerified,
				Token:        "secret",
				Mode:         config.AttestEndpoint,
				Measurements: []string{"aa", "bb"},
				WorkloadName: "api",
				MinTCB:       &config.TCBFloor{Bootloader: 3, TEE: 0, SNP: 8, Microcode: 115},
				DiscoveryURL: "https://127.0.0.1:9443/",
			},
			{Local: "127.0.0.1:8081", Remote: "https://127.0.0.2/", Status: config.StatusUnknown},
		},
		Certs: []config.Cert{ca},
	})

	var got remoteList
	structured(t, call(t, connect(t), "list_remotes", nil), &got)

	want := remoteList{
		Remotes: []listedRemote{
			{
				Local:      "127.0.0.1:8080",
				Remote:     "https://127.0.0.1:8443/v1/",
				Mode:       "attest-lb",
				TokenSet:   true,
				LastStatus: config.StatusVerified,
				Pins: map[string]any{
					"measurements":  []any{"aa", "bb"},
					"workload_name": "api",
					"min_tcb":       map[string]any{"bootloader": 3.0, "tee": 0.0, "snp": 8.0, "microcode": 115.0},
				},
			},
			{Local: "127.0.0.1:8081", Remote: "https://127.0.0.2/", Mode: "", TokenSet: false, LastStatus: config.StatusUnknown, Pins: map[string]any{}},
		},
		TrustedCAs: []trustedCA{{Fingerprint: fingerprint}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("list_remotes =\n%+v\nwant\n%+v", got, want)
	}
}

// TestEveryRemoteKeyIsPinnedOrWithheld forces a decision for each config key:
// a key added to config.Remote fails here until it is listed as a pin or withheld.
func TestEveryRemoteKeyIsPinnedOrWithheld(t *testing.T) {
	keys := remoteKeys()
	for _, key := range keys {
		pinned, withheld := slices.Contains(pinKeys, key), slices.Contains(withheldKeys, key)
		if pinned == withheld {
			t.Errorf("config key %q: pinned=%v withheld=%v, want exactly one", key, pinned, withheld)
		}
	}
	for _, key := range slices.Concat(pinKeys, withheldKeys) {
		if !slices.Contains(keys, key) {
			t.Errorf("%q is not a config key of config.Remote", key)
		}
	}
}

// TestPinsOfAFullyPinnedRemote sets every field, so a withheld key that leaks
// into pins, or a pin key that is dropped, shows up.
func TestPinsOfAFullyPinnedRemote(t *testing.T) {
	var r config.Remote
	fillEveryField(reflect.ValueOf(&r).Elem())
	pins, err := pinsOf(r)
	if err != nil {
		t.Fatal(err)
	}
	if got := slices.Sorted(maps.Keys(pins)); !slices.Equal(got, slices.Sorted(slices.Values(pinKeys))) {
		t.Fatalf("pins keys = %v, want exactly %v", got, pinKeys)
	}
}

func remoteKeys() []string {
	remote := reflect.TypeFor[config.Remote]()
	keys := make([]string, 0, remote.NumField())
	for field := range remote.Fields() {
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		keys = append(keys, name)
	}
	return keys
}

// fillEveryField gives every field of the struct v a non-zero value.
func fillEveryField(v reflect.Value) {
	for i := range v.NumField() {
		field := v.Field(i)
		switch field.Kind() {
		case reflect.String:
			field.SetString("x")
		case reflect.Bool:
			field.SetBool(true)
		case reflect.Slice:
			field.Set(reflect.Append(field, reflect.ValueOf("x").Convert(field.Type().Elem())))
		case reflect.Pointer:
			field.Set(reflect.New(field.Type().Elem()))
		default:
			panic("fillEveryField: unhandled kind " + field.Kind().String())
		}
	}
}
