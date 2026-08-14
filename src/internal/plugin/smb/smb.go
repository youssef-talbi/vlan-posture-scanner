// Package smb detects whether SMBv1 is enabled on a host. SMBv1 is the
// protocol EternalBlue (MS17-010) exploits, and the vulnerability that
// WannaCry and NotPetya spread through. This check is deliberately
// safe: it sends a single protocol-negotiation request and reads the
// reply. It never sends the exploit payload, so it cannot crash or
// compromise the target — it only asks "do you still speak SMBv1?".
package smb

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"tlsvlanscanner/internal/plugin"
)

type Plugin struct {
	DialTimeout time.Duration
}

func New() *Plugin { return &Plugin{DialTimeout: 5 * time.Second} }

func (p *Plugin) Name() string { return "smb-scanner" }

// Ports: 445 is direct SMB; 139 is SMB over NetBIOS, still seen on
// older systems.
func (p *Plugin) Ports() []int { return []int{445, 139} }

// negotiateSMB1 is an SMB_COM_NEGOTIATE request offering only the
// SMBv1 dialects. A host with SMBv1 enabled answers with an SMBv1
// header; a host with SMBv1 disabled rejects it or drops it. This is
// the standard, non-intrusive way to detect SMBv1 exposure.
var negotiateSMB1 = buildNegotiate()

// sessionSetupSMB1 is a minimal anonymous SMB_COM_SESSION_SETUP_ANDX.
// Its response carries the Native OS string. It logs nobody in — the
// username and password fields are empty — so it is a safe probe, the
// same first step any SMB client performs.
var sessionSetupSMB1 = buildSessionSetup()

func (p *Plugin) Scan(t plugin.Target) ([]plugin.Finding, error) {
	addr := net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
	conn, err := net.DialTimeout("tcp", addr, p.DialTimeout)
	if err != nil {
		return nil, nil
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(p.DialTimeout))
	if _, err := conn.Write(negotiateSMB1); err != nil {
		return nil, nil
	}

	// Read the 4-byte NetBIOS session header, then the SMB header.
	head := make([]byte, 4)
	if _, err := readFull(conn, head); err != nil {
		return nil, nil
	}
	msgLen := int(binary.BigEndian.Uint32(head) & 0x00FFFFFF)
	if msgLen < 5 || msgLen > 4096 {
		return nil, nil
	}
	body := make([]byte, msgLen)
	if _, err := readFull(conn, body); err != nil {
		return nil, nil
	}

	// An SMBv1 reply starts with 0xFF 'S' 'M' 'B'. Its presence means
	// the host accepted an SMBv1 negotiation — SMBv1 is enabled.
	if len(body) < 5 || body[0] != 0xFF || body[1] != 'S' || body[2] != 'M' || body[3] != 'B' {
		return nil, nil
	}

	// Try to learn the host OS. An SMBv1 session-setup response carries
	// a "Native OS" string ("Windows 10 Pro", "Windows Server 2008 R2",
	// "Samba ...") that decides everything about severity: only legacy
	// Windows is a real MS17-010 risk. This is best-effort — a hardened
	// host may reject the anonymous setup, and then osName is empty and
	// the finding stays honestly OS-unknown.
	osName := p.readNativeOS(conn)
	sev, osNote, osCat := classifyByOS(osName)

	// For Windows or unknown-OS hosts, confirm MS17-010 with Nmap's
	// validated script rather than guessing from the OS name. Non-Windows
	// hosts (Samba, printers) are skipped — they cannot be EternalBlue.
	ms17 := ms17Unknown
	if (isWindows(osName) || osName == "") && osCat != osAppliance {
		var nmapOS string
		ms17, nmapOS = confirmMS17010(t.Host, t.Port, p.DialTimeout*4)
		// The SMB session setup often does not disclose the OS, but
		// Nmap's stack fingerprinting usually does. Use it to fill the
		// gap so the finding names the OS instead of "not disclosed".
		if osName == "" && nmapOS != "" {
			osName = nmapOS
			sev, osNote, osCat = classifyByOS(osName)
		}
	}
	switch ms17 {
	case ms17Vulnerable:
		sev = plugin.SeverityCritical
		osCat = osWindowsLegacy
		osNote = "CONFIRMED vulnerable to MS17-010 (EternalBlue) by Nmap's smb-vuln-ms17-010 check — this host can be remotely compromised and is how WannaCry spreads. Patch KB4012212 (or later) and disable SMBv1 immediately."
	case ms17Patched:
		sev = plugin.SeverityHigh
		osNote = "MS17-010 is patched (confirmed by Nmap), so this host is not EternalBlue-exploitable. SMBv1 should still be disabled — it has no modern encryption or signing."
	case ms17NoNmap:
		// Confirmation unavailable; keep the OS-tier severity and say so.
		osNote += " (Install Nmap on the scanner host to auto-confirm MS17-010; without it this stays an OS-based estimate. Manually: nmap -p445 --script smb-vuln-ms17-010 " + t.Host + ")"
	case ms17AuthBlocked:
		// SMBv1 is confirmed on, but the host refused both an anonymous
		// and a guest session, so Nmap could not reach the one request
		// that separates patched from unpatched. That refusal is itself a
		// sign the SMB hardening is working; keep the OS-tier severity and
		// point at the two ways to close the patch question without a live
		// credentialed scan.
		osNote += " Patch state could not be read from the network: the host refused both an anonymous and a guest SMB session, so the MS17-010 check could not run (a good sign its SMB hardening is doing its job). Confirm the patch with a credentialed check, or by cross-referencing the endpoint team's WSUS/SCCM export by hostname."
	}

	desc := fmt.Sprintf("%s has SMBv1 enabled — an obsolete protocol with no encryption or signing", t.Host)
	if osName != "" {
		desc = fmt.Sprintf("%s (%s) has SMBv1 enabled — an obsolete protocol with no encryption or signing", t.Host, osName)
	}

	evidence := "host accepted an SMBv1 protocol negotiation on port " + strconv.Itoa(t.Port)
	if osName != "" {
		evidence += "; host reports OS: " + osName
	} else {
		evidence += "; OS string not disclosed"
	}
	switch ms17 {
	case ms17Vulnerable:
		evidence += "; MS17-010 (Nmap): VULNERABLE"
	case ms17Patched:
		evidence += "; MS17-010 (Nmap): patched"
	case ms17NoNmap:
		evidence += "; MS17-010: not confirmed (Nmap not installed)"
	case ms17AuthBlocked:
		evidence += "; MS17-010: patch state undetermined (host refused anonymous and guest SMB sessions — hardened)"
	case ms17Unknown:
		if isWindows(osName) || osName == "" {
			evidence += "; MS17-010: inconclusive (Nmap script returned no verdict)"
		}
	}

	// Carry the MS17-010 verdict so the dashboard can distinguish a
	// confirmed-vulnerable host from one that merely has SMBv1 on.
	verdict := ""
	switch ms17 {
	case ms17Vulnerable:
		verdict = "MS17-010 confirmed vulnerable"
	case ms17Patched:
		verdict = "MS17-010 patched"
	case ms17AuthBlocked:
		verdict = "MS17-010 patch state undetermined (host hardened)"
	}

	return []plugin.Finding{{
		Host:             t.Host,
		Port:             t.Port,
		Plugin:           p.Name(),
		CheckName:        "smbv1_enabled",
		Class:            "vuln",
		Discriminator:    verdict,
		RemediationGroup: string(osCat),
		Severity:         sev,
		Description:      desc,
		Evidence:         evidence,
		Remediation:      "Disable SMBv1. It has no modern encryption or signing and exposes credentials and file traffic. " + osNote,
		Compliance:       []string{"CIS 9.1", "PCI-DSS 2.2.7"},
		Timestamp:        time.Now().UTC(),
	}}, nil
}

// buildNegotiate constructs the SMB_COM_NEGOTIATE request once. The
// dialect strings are the classic SMBv1 set a vulnerable host answers.
func buildNegotiate() []byte {
	dialects := []string{
		"\x02PC NETWORK PROGRAM 1.0\x00",
		"\x02LANMAN1.0\x00",
		"\x02Windows for Workgroups 3.1a\x00",
		"\x02LM1.2X002\x00",
		"\x02LANMAN2.1\x00",
		"\x02NT LM 0.12\x00",
	}
	var payload []byte
	for _, d := range dialects {
		payload = append(payload, []byte(d)...)
	}

	// SMB header: protocol id, command 0x72 (negotiate), zeroed status
	// and flags, then the negotiate body (word count 0, byte count,
	// dialects).
	smb := []byte{0xFF, 'S', 'M', 'B', 0x72}
	smb = append(smb, make([]byte, 27)...) // status, flags, pid, mid etc.
	smb = append(smb, 0x00)                // WordCount
	bc := make([]byte, 2)
	binary.LittleEndian.PutUint16(bc, uint16(len(payload)))
	smb = append(smb, bc...)
	smb = append(smb, payload...)

	// NetBIOS session header: type 0, then 3-byte big-endian length.
	nb := make([]byte, 4)
	nb[0] = 0x00
	nb[1] = byte(len(smb) >> 16)
	nb[2] = byte(len(smb) >> 8)
	nb[3] = byte(len(smb))
	return append(nb, smb...)
}

func buildSessionSetup() []byte {
	// SMB header with command 0x73 (session setup andx).
	smb := []byte{0xFF, 'S', 'M', 'B', 0x73}
	smb = append(smb, make([]byte, 27)...) // status, flags, pid, uid, mid

	// A session-setup-andx parameter block requesting no security blob
	// and announcing a basic capability set. WordCount 13.
	params := []byte{
		0xFF, 0x00, // AndXCommand: none
		0x00, 0x00, // AndXOffset
		0xFF, 0xFF, // MaxBufferSize
		0x02, 0x00, // MaxMpxCount
		0x01, 0x00, // VcNumber
		0x00, 0x00, 0x00, 0x00, // SessionKey
		0x00, 0x00, // ANSI password length (0 = anonymous)
		0x00, 0x00, // Unicode password length
		0x00, 0x00, 0x00, 0x00, // reserved
		0x00, 0x00, 0x00, 0x00, // Capabilities
	}

	// Data: empty account/domain, then our own OS strings (ASCII).
	data := []byte("\x00Go\x00Go\x00")

	smb = append(smb, byte(len(params)/2)) // WordCount
	smb = append(smb, params...)
	bc := make([]byte, 2)
	binary.LittleEndian.PutUint16(bc, uint16(len(data)))
	smb = append(smb, bc...)
	smb = append(smb, data...)

	nb := make([]byte, 4)
	nb[0] = 0x00
	nb[1] = byte(len(smb) >> 16)
	nb[2] = byte(len(smb) >> 8)
	nb[3] = byte(len(smb))
	return append(nb, smb...)
}

func readFull(c net.Conn, buf []byte) (int, error) {
	got := 0
	for got < len(buf) {
		n, err := c.Read(buf[got:])
		if n > 0 {
			got += n
		}
		if err != nil {
			return got, err
		}
	}
	return got, nil
}

// classifyByOS turns a reported OS string into a severity and a
// remediation note. The point is to separate the real MS17-010 danger
// (legacy Windows) from hosts where SMBv1 is a hygiene issue but not an
// EternalBlue risk (modern Windows, Linux, appliances).
// osCategory tells the dashboard how to word a finding without re-parsing
// the OS string: only "windows" hosts should mention EternalBlue.
type osCategory string

const (
	osWindowsLegacy osCategory = "windows-legacy"
	osWindowsModern osCategory = "windows-modern"
	osNonWindows    osCategory = "non-windows"
	osAppliance     osCategory = "appliance"
	osUnknownCat    osCategory = "unknown"
)

// isPrinter reports whether an OS/device string looks like a printer or
// print appliance. These are flagged but at lower priority: an SMBv1
// printer is a real finding (CIS/PCI do not exempt it), just not an
// MS17-010 risk and not the first thing to fix.
func isPrinter(l string) bool {
	return containsAny(l,
		"printer", "jetdirect", "laserjet", "officejet", "hp ", "lexmark",
		"canon", "epson", "brother", "xerox", "kyocera", "ricoh",
		"print server", "cups")
}

func classifyByOS(os string) (plugin.Severity, string, osCategory) {
	l := strings.ToLower(os)

	switch {
	case l == "":
		// Unknown: cannot rule MS17-010 in or out, so stay cautious.
		return plugin.SeverityHigh,
			"The host did not disclose its OS, so MS17-010 exposure is unconfirmed. If this is Windows, confirm the MS17-010 patch (KB4012212 or later); if Linux or an appliance, it is not MS17-010-vulnerable but SMBv1 should still be off.",
			osUnknownCat

	case isPrinter(l):
		// Printers and print appliances: a real finding, but low
		// priority and never an MS17-010 risk.
		return plugin.SeverityLow,
			fmt.Sprintf("This looks like a printer or print appliance (%s). It is not vulnerable to MS17-010, but SMBv1 exposes traffic and should be turned off in the device's admin panel if the vendor allows it.", os),
			osAppliance

	case containsAny(l, "windows 2000", "windows xp", "windows 7", "windows vista",
		"server 2003", "server 2008", "windows server 2008",
		"windows 2003", "windows 2008", "vista", " xp", "2008|", "|2008",
		"windows server 2003"):
		// Legacy Windows: the population WannaCry actually hit. Nmap often
		// reports these as pipe-separated families ("Windows 2008|7|Vista")
		// or bare tokens, so match the version numbers directly rather
		// than only the "server 20xx" phrasing.
		return plugin.SeverityCritical,
			"This is a legacy Windows version in the range MS17-010 (EternalBlue/WannaCry) targets. Confirm the MS17-010 patch (KB4012212 or later) urgently — an unpatched host here can be compromised remotely and spread to the whole segment.",
			osWindowsLegacy

	case containsAny(l, "windows 10", "windows 11", "server 2012", "server 2016",
		"server 2019", "server 2022"):
		// Modern Windows: patched against MS17-010 by default for years,
		// but SMBv1 being on is still a real misconfiguration.
		return plugin.SeverityHigh,
			"This is a modern Windows version, patched against MS17-010 by default — EternalBlue is unlikely, but SMBv1 should still be disabled as it has no encryption or signing.",
			osWindowsModern

	case containsAny(l, "samba", "unix", "linux"):
		// Not Windows: cannot be EternalBlue-vulnerable.
		return plugin.SeverityHigh,
			"This host is not Windows, so it is not vulnerable to MS17-010 (EternalBlue). SMBv1 should still be disabled because it exposes credentials and file traffic.",
			osNonWindows

	case strings.Contains(l, "windows"):
		// Some Windows string we did not match above (an unusual build or
		// an odd Nmap format). It is still Windows, so treat it cautiously
		// as needing MS17-010 confirmation rather than mislabelling it
		// "non-Windows" — the MS17-010 check still runs for it.
		return plugin.SeverityHigh,
			"This is a Windows host whose exact version was not recognised. Confirm the MS17-010 patch (KB4012212 or later); SMBv1 should be disabled regardless.",
			osUnknownCat

	default:
		// A recognised but uncategorised non-Windows string (often a NAS).
		return plugin.SeverityHigh,
			fmt.Sprintf("Host reports %q, which is not a Windows version MS17-010 targets. Disable SMBv1; if this is an appliance, check the vendor for an SMBv1-off option.", os),
			osNonWindows
	}
}

// isWindows reports whether the OS string names a Windows version.
func isWindows(os string) bool {
	return containsAny(strings.ToLower(os), "windows")
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// readNativeOS sends an anonymous SMBv1 session-setup and pulls the
// Native OS string from the response. It is best-effort: on any error,
// rejection, or unparseable reply it returns "" and the caller treats
// the OS as unknown. It never sends credentials and never exploits.
func (p *Plugin) readNativeOS(conn net.Conn) string {
	conn.SetDeadline(time.Now().Add(p.DialTimeout))
	if _, err := conn.Write(sessionSetupSMB1); err != nil {
		return ""
	}
	head := make([]byte, 4)
	if _, err := readFull(conn, head); err != nil {
		return ""
	}
	msgLen := int(binary.BigEndian.Uint32(head) & 0x00FFFFFF)
	if msgLen < 32 || msgLen > 8192 {
		return ""
	}
	body := make([]byte, msgLen)
	if _, err := readFull(conn, body); err != nil {
		return ""
	}
	return extractNativeOS(body)
}

// extractNativeOS finds the Native OS string in a session-setup
// response. After the SMB header and parameter block comes a byte-count
// field followed by the strings; the first null-terminated run of
// printable text is the OS. This is tolerant by design: a wrong guess
// is better swallowed (returning "") than reported as a fact.
func extractNativeOS(body []byte) string {
	// The Native OS sits in the data section, past the fixed header.
	// Rather than parse every field exactly, scan the data area for the
	// first plausible OS string. Windows encodes it as UTF-16LE, Samba
	// often as ASCII, so handle both.
	if len(body) < 37 {
		return ""
	}
	data := body[36:] // skip the 32-byte header + a little of the params

	if s := firstUTF16String(data); s != "" {
		return s
	}
	return firstASCIIString(data)
}

func firstUTF16String(b []byte) string {
	var out []rune
	for i := 0; i+1 < len(b); i += 2 {
		r := rune(b[i]) | rune(b[i+1])<<8
		if r == 0 {
			if len(out) >= 3 && looksLikeOS(string(out)) {
				return strings.TrimSpace(string(out))
			}
			out = out[:0]
			continue
		}
		if r < 0x20 || r > 0x7e {
			out = out[:0]
			continue
		}
		out = append(out, r)
		if len(out) > 64 {
			out = out[:0]
		}
	}
	return ""
}

func firstASCIIString(b []byte) string {
	var out []byte
	for _, c := range b {
		if c == 0 {
			if len(out) >= 3 && looksLikeOS(string(out)) {
				return strings.TrimSpace(string(out))
			}
			out = out[:0]
			continue
		}
		if c < 0x20 || c > 0x7e {
			out = out[:0]
			continue
		}
		out = append(out, c)
		if len(out) > 64 {
			out = out[:0]
		}
	}
	return ""
}

// looksLikeOS keeps the scanner from reporting random printable bytes
// as an OS. It accepts strings that name a known OS family or a common
// appliance/printer, since those are the device identities we classify.
func looksLikeOS(s string) bool {
	l := strings.ToLower(s)
	return containsAny(l, "windows", "samba", "unix", "linux") || isPrinter(l)
}
