package smb

import (
	"testing"
	"time"
)

// TestParseNmapMS17 covers the verdict parsing, with particular attention
// to the safety rule: anything short of an explicit patched marker must
// stay unknown, never "patched".
func TestParseNmapMS17(t *testing.T) {
	cases := []struct {
		name string
		out  string
		want ms17Result
	}{
		{"vulnerable", "Host script results:\n| smb-vuln-ms17-010:\n|   State: VULNERABLE\n", ms17Vulnerable},
		{"patched explicit", "| smb-vuln-ms17-010:\n|   State: NOT VULNERABLE\n", ms17Patched},
		{"patched phrase", "This system is patched against ms17-010\n", ms17Patched},
		{"auth error", "| smb-vuln-ms17-010: ERROR: Script execution failed\n| NT_STATUS_ACCESS_DENIED\n", ms17Unknown},
		{"could not connect", "Could not connect to 'IPC$'\n", ms17Unknown},
		// The dangerous case: the script name appears but there is no
		// verdict line. This must NOT be read as patched.
		{"bare name no verdict", "Nmap scan report\n| smb-vuln-ms17-010:\n|_  (nothing conclusive)\n", ms17Unknown},
		{"empty", "", ms17Unknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := parseNmapMS17(c.out); got != c.want {
				t.Errorf("parseNmapMS17(%q) = %v, want %v", c.name, got, c.want)
			}
		})
	}
}

func TestLooksLikeAuthRejection(t *testing.T) {
	auth := []string{
		"NT_STATUS_ACCESS_DENIED",
		"nt_status_logon_failure",
		"Could not connect to 'IPC$'",
		"SMB: ERROR: Session setup failed",
	}
	for _, s := range auth {
		if !looksLikeAuthRejection(s) {
			t.Errorf("looksLikeAuthRejection(%q) = false, want true", s)
		}
	}
	notAuth := []string{
		"State: VULNERABLE",
		"Note: Host seems down",
		"Failed to resolve host",
		"",
	}
	for _, s := range notAuth {
		if looksLikeAuthRejection(s) {
			t.Errorf("looksLikeAuthRejection(%q) = true, want false", s)
		}
	}
}

// stubRuns queues canned outputs for successive runScript calls and
// records how many times it was invoked, so the two-pass flow can be
// checked without Nmap.
type stubRuns struct {
	outputs []string
	calls   int
}

func (s *stubRuns) run(host string, port int, timeout time.Duration, extraArgs ...string) string {
	out := ""
	if s.calls < len(s.outputs) {
		out = s.outputs[s.calls]
	}
	s.calls++
	return out
}

func TestConfirmTwoPass(t *testing.T) {
	// haveNmap() must report true for the flow to reach runScript; point
	// nmapPath at a dummy for the duration of the test.
	savedPath, savedRun := nmapPath, runScript
	nmapPath = "nmap"
	defer func() { nmapPath, runScript = savedPath, savedRun }()

	const (
		vuln    = "|   State: VULNERABLE\n"
		patched = "|   State: NOT VULNERABLE\n"
		denied  = "| smb-vuln-ms17-010: ERROR\n| NT_STATUS_ACCESS_DENIED\n"
		crash   = "| smb-vuln-ms17-010: ERROR: Script execution failed\n" // no auth marker
	)

	cases := []struct {
		name      string
		outputs   []string
		want      ms17Result
		wantCalls int
	}{
		{"null vulnerable, no retry", []string{vuln}, ms17Vulnerable, 1},
		{"null patched, no retry", []string{patched}, ms17Patched, 1},
		{"null denied then guest vulnerable", []string{denied, vuln}, ms17Vulnerable, 2},
		{"null denied then guest patched", []string{denied, patched}, ms17Patched, 2},
		{"null denied then guest denied -> auth blocked", []string{denied, denied}, ms17AuthBlocked, 2},
		{"null crash (no auth marker), no retry", []string{crash}, ms17Unknown, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			stub := &stubRuns{outputs: c.outputs}
			runScript = stub.run
			got, _ := confirmMS17010("10.0.0.5", 445, time.Second)
			if got != c.want {
				t.Errorf("verdict = %v, want %v", got, c.want)
			}
			if stub.calls != c.wantCalls {
				t.Errorf("runScript calls = %d, want %d", stub.calls, c.wantCalls)
			}
		})
	}
}
