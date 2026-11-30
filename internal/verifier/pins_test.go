package verifier

import (
	"context"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
)

// c8sSandboxExt is the sandbox ID extension as C8s encodes it, a UTF8String.
func c8sSandboxExt(t *testing.T, id string) pkix.Extension {
	t.Helper()
	ext, err := armtls.MarshalSandboxIDExtension(id)
	if err != nil {
		t.Fatal(err)
	}
	if tag := ext.Value[0]; tag != asn1.TagUTF8String {
		t.Fatalf("C8s encodes the sandbox ID with ASN.1 tag %d, want UTF8String (%d)", tag, asn1.TagUTF8String)
	}
	return ext
}

// sandboxExt is the sandbox ID extension as an IA5String.
func sandboxExt(t *testing.T, id string) pkix.Extension {
	t.Helper()
	value, err := asn1.MarshalWithParams(id, "ia5")
	if err != nil {
		t.Fatal(err)
	}
	return pkix.Extension{Id: oidSandboxID, Value: value}
}

func TestAttestLBSandboxID(t *testing.T) {
	stamp := func(t *testing.T) pkix.Extension {
		return stampExt(t, "api", "7", sha256Of(defaultAllowlistRaw))
	}
	for _, tc := range []struct {
		name    string
		exts    func(t *testing.T) []pkix.Extension
		pin     string
		want    string
		wantErr string
	}{
		{name: "reported unpinned", exts: func(t *testing.T) []pkix.Extension { return []pkix.Extension{stamp(t), sandboxExt(t, "abc123")} }, want: "abc123"},
		{name: "UTF8String ID reported", exts: func(t *testing.T) []pkix.Extension { return []pkix.Extension{stamp(t), c8sSandboxExt(t, "abc123")} }, want: "abc123"},
		{name: "pin matches", exts: func(t *testing.T) []pkix.Extension { return []pkix.Extension{stamp(t), sandboxExt(t, "abc123")} }, pin: "abc123", want: "abc123"},
		{name: "pin mismatch", exts: func(t *testing.T) []pkix.Extension { return []pkix.Extension{stamp(t), sandboxExt(t, "abc123")} }, pin: "other", wantErr: "does not match the pinned"},
		{name: "pin without the extension", exts: func(t *testing.T) []pkix.Extension { return []pkix.Extension{stamp(t)} }, pin: "abc123", wantErr: "carries no sandbox ID"},
		{name: "malformed ID fails unpinned", exts: func(t *testing.T) []pkix.Extension { return []pkix.Extension{stamp(t), sandboxExt(t, "a b")} }, wantErr: "sandbox ID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubEvidence(t)
			f := newLBFixture(t, fixtureOpts{stampExts: tc.exts(t)})
			ts := f.newServer(t, bundleSpec{})
			r := measuredRemote()
			r.SandboxID = tc.pin
			v, err := newLBAttester(t, ts, r, nil).Attest(context.Background())
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Attest() = %v, want an error containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if v.SandboxID != tc.want {
				t.Errorf("SandboxID = %q, want %q", v.SandboxID, tc.want)
			}
		})
	}
}

func TestAttestLBInitData(t *testing.T) {
	committed := sha256Of([]byte("init-data document"))
	for _, tc := range []struct {
		name    string
		pin     []byte
		wantErr string
	}{
		{name: "match", pin: committed},
		{name: "mismatch", pin: sha256Of([]byte("other")), wantErr: "init-data"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := stubEvidenceClaims(t, stubClaims{initDataMatch: committed})
			ts := newLBFixture(t, fixtureOpts{}).newServer(t, bundleSpec{})
			r := measuredRemote()
			r.InitDataDigest = hexOf(tc.pin)
			_, err := newLBAttester(t, ts, r, nil).Attest(context.Background())
			if string(calls.pins.initData) != string(tc.pin) {
				t.Errorf("init-data pin handed to the verifier = %x, want %x", calls.pins.initData, tc.pin)
			}
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("Attest() = %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestAttestLBManualRTMRs(t *testing.T) {
	for _, tc := range []struct {
		name     string
		rtmrs    []string
		specific bool
		wantErr  string
	}{
		{name: "kernel and rootfs pinned by hand", rtmrs: []string{"1=" + rtmr1Hex, "2=" + rtmr2Hex}},
		{name: "kernel mismatch", rtmrs: []string{"1=" + rtmr2Hex, "2=" + rtmr2Hex}, wantErr: "RTMR[1]"},
		{name: "kernel alone is not an image pin", rtmrs: []string{"1=" + rtmr1Hex}, wantErr: "needs an image pin"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubEvidenceClaims(t, tdxStubClaims())
			ts := newLBFixture(t, fixtureOpts{}).newServer(t, bundleSpec{platform: "tdx"})
			r := config.Remote{Mode: config.AttestEndpoint, Measurements: []string{mrtdHex}, RTMRs: tc.rtmrs}
			v, err := newLBAttester(t, ts, r, nil).Attest(context.Background())
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Attest() = %v, want an error containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if want := "1:" + rtmr1Hex + " 2:" + rtmr2Hex; strings.Join(v.RTMRsPinned, " ") != want {
				t.Errorf("RTMRsPinned = %v, want %s", v.RTMRsPinned, want)
			}
		})
	}
}

func sha256Of(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

func hexOf(b []byte) string { return hex.EncodeToString(b) }

func setAlone(t *testing.T, field string) config.Remote {
	t.Helper()
	var r config.Remote
	v := reflect.ValueOf(&r).Elem().FieldByName(field)
	switch v.Interface().(type) {
	case string:
		v.SetString("x")
	case []string:
		v.Set(reflect.ValueOf([]string{"x"}))
	case bool:
		v.SetBool(true)
	case config.AuthType, config.TrustStatus, config.AttestMode:
		v.SetString("x")
	case *config.TCBFloor:
		v.Set(reflect.ValueOf(&config.TCBFloor{Bootloader: 1}))
	case *config.CertPin:
		v.Set(reflect.ValueOf(&config.CertPin{}))
	default:
		t.Fatalf("remote field %s has type %s: teach setAlone to set it", field, v.Type())
	}
	return r
}

// TestEveryRemoteFieldIsAPinOrNamedAsNone fails when a field is added to a
// remote without deciding whether it is a pin that needs attest-lb.
func TestEveryRemoteFieldIsAPinOrNamedAsNone(t *testing.T) {
	notPins := []string{"Local", "Remote", "Auth", "Status", "Token", "Mode", "DiscoveryURL", "ServerName", "AllowedHosts", "AllowedOrigins", "Pin"}
	removedPins := []string{"StaticAllowlist", "InitData"}
	for _, field := range reflect.VisibleFields(reflect.TypeOf(config.Remote{})) {
		for _, mode := range []config.AttestMode{config.AttestNone, config.AttestTACert} {
			r := setAlone(t, field.Name)
			if field.Name != "Mode" {
				r.Mode = mode
			}
			err := RequireAttestLBForPins(r)
			if slices.Contains(notPins, field.Name) {
				if err != nil {
					t.Errorf("%s alone in mode %q = %v, want it accepted: it is not a pin", field.Name, r.Mode, err)
				}
				continue
			}
			wantErr := "requires --mode attest-lb"
			if slices.Contains(removedPins, field.Name) {
				wantErr = "no longer supported"
			}
			if err == nil || !strings.Contains(err.Error(), wantErr) {
				t.Errorf("%s alone in mode %q = %v, want it refused with %q", field.Name, r.Mode, err, wantErr)
			}
		}
		r := setAlone(t, field.Name)
		r.Mode = config.AttestEndpoint
		if err := RequireAttestLBForPins(r); err != nil {
			t.Errorf("%s alone in attest-lb = %v, want it accepted", field.Name, err)
		}
	}
}

func TestAnAllZeroTCBFloorIsNotAPin(t *testing.T) {
	if err := RequireAttestLBForPins(config.Remote{MinTCB: &config.TCBFloor{}}); err != nil {
		t.Errorf("an all-zero min_tcb with no mode = %v, want it accepted: it gates nothing", err)
	}
}
