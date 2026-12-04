package policylog

import (
	"strings"
	"testing"
)

// A router answers a page past its head with null entries, which reads as an
// empty page; every other departure from the envelope is refused.
func TestVerifierAddPageEnvelope(t *testing.T) {
	head := `"head":{"v":1,"cluster":"lane","seq":0,"hash":"` + strings.Repeat("00", 32) + `"}`
	tests := []struct {
		name    string
		page    string
		wantErr bool
	}{
		{name: "empty", page: `{"entries":[],` + head + `}`},
		{name: "null_entries", page: `{"entries":null,` + head + `}`},
		{name: "no_entries", page: `{` + head + `}`, wantErr: true},
		{name: "null_entries_in_another_case", page: `{"Entries":null,` + head + `}`, wantErr: true},
		{name: "null_head", page: `{"entries":null,"head":null}`, wantErr: true},
		{name: "unknown_member", page: `{"entries":null,"x":1,` + head + `}`, wantErr: true},
		{name: "other_head_version", page: `{"entries":[],` + strings.Replace(head, `"v":1`, `"v":2`, 1) + `}`, wantErr: true},
		{name: "other_cluster", page: `{"entries":[],` + strings.Replace(head, `"lane"`, `"other"`, 1) + `}`, wantErr: true},
		{name: "unknown_head_member", page: `{"entries":[],` + strings.Replace(head, `"v":1`, `"v":1,"x":1`, 1) + `}`, wantErr: true},
		{name: "version_beside_head", page: `{"v":1,"entries":[],` + head + `}`, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := NewVerifier(Pin{Cluster: "lane"})
			err := v.AddPage([]byte(tt.page))
			if (err != nil) != tt.wantErr {
				t.Fatalf("AddPage(%s) = %v, want error %t", tt.page, err, tt.wantErr)
			}
			if err != nil && CodeOf(err) != CodeLogInvalid {
				t.Errorf("AddPage(%s) = %v, want code %s", tt.page, err, CodeLogInvalid)
			}
			if err == nil && v.Next() != 0 {
				t.Errorf("AddPage(%s): Next() = %d, want 0", tt.page, v.Next())
			}
		})
	}
}
