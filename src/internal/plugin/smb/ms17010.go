package smb

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// MS17-010 confirmation is delegated to Nmap's smb-vuln-ms17-010 script
// rather than reimplemented. That script has been validated against
// every Windows version over many years; a hand-rolled SMB transaction
// is easy to get subtly wrong, and a wrong "patched" verdict on a
// vulnerable host is the most dangerous failure a scanner can have.
//
// The scanner screens (finds SMBv1, tiers by OS) on its own; Nmap is
// used only for the one step that genuinely needs a battle-tested
// engine. If Nmap is not installed, the finding stays at OS-tier
// severity and says so — the tool never guesses the patch state.

type ms17Result int

const (
	ms17Unknown ms17Result = iota // could not determine (script crashed or output unparseable)
	ms17Vulnerable
	ms17Patched
	ms17NoNmap      // nmap not available on this host
	ms17AuthBlocked // SMBv1 is confirmed on, but the host refused both an anonymous and a guest session, so the patch-state probe could never run. This is the hardened-host case: not inconclusive noise, but a host actively refusing unauthenticated inspection.
)

// nmapAvailable is resolved once. An absent nmap is not an error; it
// just means confirmation is unavailable and findings stay at OS tier.
var nmapPath, _ = exec.LookPath("nmap")

func haveNmap() bool { return nmapPath != "" }

// runScript is the seam the two-pass logic calls. In production it is the
// real Nmap invocation; tests replace it with a stub so the anonymous →
// guest decision flow can be verified without shelling out.
var runScript = runMS17Script

// confirmMS17010 tries to reach a patch verdict against a single host
// without any credentials. It first runs Nmap's ms17-010 script with the
// default anonymous (null) session. If that is refused by a hardened host
// — and only if it is refused — it makes one more unauthenticated attempt
// using the built-in guest account with an empty password. Some hosts
// block null sessions but still let guest complete the tree-connect the
// check needs; guest carries no real account, so this stays an
// unauthenticated probe rather than a credentialed scan.
//
// It returns the verdict and any OS string Nmap identified (which uses
// TCP/IP stack fingerprinting and often succeeds where the SMB session
// setup does not disclose the OS). When both null and guest are refused
// the verdict is ms17AuthBlocked — the honest "patch state cannot be read
// from an unauthenticated position" case, not a bare "inconclusive".
func confirmMS17010(host string, port int, timeout time.Duration) (ms17Result, string) {
	if !haveNmap() {
		return ms17NoNmap, ""
	}

	// First pass: the script's default null session. On an unhardened
	// host this reaches a verdict by itself and we are done.
	out := runScript(host, port, timeout)
	if len(out) == 0 {
		return ms17Unknown, ""
	}
	verdict := parseNmapMS17(out)
	osGuess := parseNmapOS(out)

	// A definitive verdict from the anonymous pass is the whole answer.
	if verdict == ms17Vulnerable || verdict == ms17Patched {
		return verdict, osGuess
	}

	// No verdict. Only a session refusal is worth a second pass: a host
	// we could not reach at all, or a script that crashed, would not be
	// helped by different credentials, and a repeat scan only adds IPS
	// noise on the target network. So we retry only when the failure looks
	// like the host turning an anonymous session away.
	if !looksLikeAuthRejection(out) {
		return ms17Unknown, osGuess
	}

	// Second pass: a guest session (username "guest", empty password).
	// This adds no privilege and simply fails closed when guest is
	// refused too.
	guestOut := runScript(host, port, timeout,
		"--script-args", "smbusername=guest,smbpassword=")
	if len(guestOut) == 0 {
		return ms17AuthBlocked, osGuess
	}
	if g := parseNmapOS(guestOut); g != "" {
		osGuess = g
	}
	switch parseNmapMS17(guestOut) {
	case ms17Vulnerable:
		return ms17Vulnerable, osGuess
	case ms17Patched:
		return ms17Patched, osGuess
	}

	// Both the anonymous and guest sessions were refused. SMBv1 is
	// confirmed exposed (the caller proved that before calling us), but
	// the patch state cannot be reached without credentials from here.
	return ms17AuthBlocked, osGuess
}

// runMS17Script runs Nmap's ms17-010 script once and returns the raw
// combined output. extraArgs lets the caller add credentials for the
// guest-session fallback; with none supplied it is the ordinary
// anonymous attempt.
func runMS17Script(host string, port int, timeout time.Duration, extraArgs ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	// -Pn: the host is already known alive (we just spoke SMB to it),
	// so skip Nmap's own host-discovery, which can be blocked and would
	// otherwise make Nmap skip the script. -O adds OS fingerprinting,
	// but it needs both an open and a closed port to work; scanning only
	// 445 often leaves it unable to fingerprint. Adding a couple of
	// almost-certainly-closed ports gives -O the closed reference it
	// needs, while --osscan-guess lets it report its best guess rather
	// than staying silent.
	args := []string{
		"-p", itoaPort(port) + ",1,7",
		"-Pn", "-O", "--osscan-guess",
		"--script", "smb-vuln-ms17-010",
	}
	args = append(args, extraArgs...)
	args = append(args, host)

	// Capture stdout AND stderr together. Nmap writes script errors and
	// OS-detection warnings to stderr, and on a script error it can exit
	// non-zero while still having produced a perfectly good OS
	// fingerprint on stdout. CombinedOutput keeps everything so we can
	// parse the OS even when the script itself failed.
	out, _ := exec.CommandContext(ctx, nmapPath, args...).CombinedOutput()
	return string(out)
}

// looksLikeAuthRejection reports whether the script failed because the
// host refused the session, as opposed to being unreachable or the
// script crashing. Only a refusal is worth retrying with guest. The
// markers are the SMB status strings Nmap surfaces when a hardened host
// turns an anonymous session away.
func looksLikeAuthRejection(out string) bool {
	lo := strings.ToLower(out)
	return containsAny(lo,
		"access_denied", "access denied",
		"logon_failure", "logon failure",
		"account_disabled", "password_expired",
		"session setup failed",
		"could not connect to 'ipc$'", "could not connect to ipc$",
	)
}

// parseNmapOS pulls the OS family from Nmap's fingerprint lines. It
// prefers the concise "Running:" line, falling back to "OS details:".
func parseNmapOS(out string) string {
	for _, line := range strings.Split(out, "\n") {
		l := strings.TrimSpace(line)
		if strings.HasPrefix(l, "Running:") {
			return strings.TrimSpace(strings.TrimPrefix(l, "Running:"))
		}
	}
	for _, line := range strings.Split(out, "\n") {
		l := strings.TrimSpace(line)
		if strings.HasPrefix(l, "OS details:") {
			return strings.TrimSpace(strings.TrimPrefix(l, "OS details:"))
		}
	}
	// --osscan-guess emits this when it is not fully confident.
	for _, line := range strings.Split(out, "\n") {
		l := strings.TrimSpace(line)
		if strings.HasPrefix(l, "Aggressive OS guesses:") {
			guess := strings.TrimSpace(strings.TrimPrefix(l, "Aggressive OS guesses:"))
			// Keep just the first guess, trimming its confidence "(96%)".
			if i := strings.Index(guess, "("); i > 0 {
				guess = strings.TrimSpace(guess[:i])
			}
			if c := strings.Index(guess, ","); c > 0 {
				guess = strings.TrimSpace(guess[:c])
			}
			return guess
		}
	}
	return ""
}

// parseNmapMS17 reads the verdict from Nmap's script output. Nmap
// prints "State: VULNERABLE" for an unpatched host and reports the
// host as patched otherwise.
func parseNmapMS17(out string) ms17Result {
	lo := strings.ToLower(out)
	switch {
	case strings.Contains(lo, "state: vulnerable"),
		strings.Contains(lo, "vulnerable to ms17-010"):
		return ms17Vulnerable
	case strings.Contains(lo, "error executing script"),
		strings.Contains(lo, "script execution failed"),
		strings.Contains(lo, "smb-vuln-ms17-010: error"),
		strings.Contains(lo, "could not connect"),
		strings.Contains(lo, "false") && strings.Contains(lo, "ms17-010"):
		// The script errored (auth/NTLM rejected, connection refused,
		// signing required). This is NOT the same as patched — we simply
		// could not determine the verdict, so report it honestly as
		// inconclusive rather than falsely reassuring "patched".
		return ms17Unknown
	case strings.Contains(lo, "this system is patched"),
		strings.Contains(lo, "state: not vulnerable"):
		return ms17Patched
	default:
		// Anything short of an explicit patched marker stays unknown. We
		// deliberately do NOT treat a bare script-name mention as
		// "patched": a false "patched" on a host that might be vulnerable
		// is the most dangerous mistake this tool can make, and the
		// guest-session retry now feeds more varied output through here,
		// so the parser must fail safe rather than reassure.
		return ms17Unknown
	}
}

func itoaPort(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
