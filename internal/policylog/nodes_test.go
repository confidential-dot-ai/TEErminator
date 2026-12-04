package policylog

import (
	"strings"
	"testing"
)

// A TDX node image is eligible only when it pins MRTD, RTMR[1] and RTMR[2]:
// MRTD alone covers the firmware, not the guest.
func TestNodeImageTDXNeedsGuestRTMRs(t *testing.T) {
	mrtd := `"` + strings.Repeat("a1", 48) + `"`
	rtmr := `"` + strings.Repeat("b2", 48) + `"`
	tests := []struct {
		name      string
		registers string
		eligible  bool
	}{
		{name: "mrtd_only"},
		{name: "rtmr1_only", registers: `,"rtmr":[null,` + rtmr + `,null,null]`},
		{name: "rtmr2_only", registers: `,"rtmr":[null,null,` + rtmr + `,null]`},
		{name: "two_registers", registers: `,"rtmr":[null,` + rtmr + `]`},
		{name: "rtmr1_and_rtmr2", registers: `,"rtmr":[null,` + rtmr + `,` + rtmr + `,null]`, eligible: true},
		{name: "rtmr1_and_rtmr2_short", registers: `,"rtmr":[null,` + rtmr + `,` + rtmr + `]`, eligible: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			item := `{"name":"worker","mrtd":` + mrtd + tt.registers + `,"launch_file":"schemaVersion: c8s-worker/v1\n"}`
			_, eligible, err := nodeImage("tdx", []byte(item))
			if err != nil || eligible != tt.eligible {
				t.Errorf("nodeImage(tdx, %s) = eligible %v, %v, want %v", item, eligible, err, tt.eligible)
			}
		})
	}
}
