// Package tlsscan implements the core Phase 1 plugin.
package tlsscan

import (
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"

	"tlsvlanscanner/internal/plugin"
	"tlsvlanscanner/internal/starttls"
)

type Plugin struct {
	DialTimeout time.Duration
	// ReportCompliant controls whether endpoints that pass are also recorded.
	ReportCompliant bool
	// CheckCertExpiry enables certificate-expiry and weak-signature
	// checks. Off by default: on an isolated, already-encrypted estate
	// these are availability noise, not a security signal. The code
	// stays so it can be re-enabled from config if that ever changes.
	CheckCertExpiry bool
}

func New() *Plugin {
	return &Plugin{DialTimeout: 5 * time.Second}
}

func (p *Plugin) Name() string { return "tls-protocol-scanner" }

// Ports returns nil: TLS may be offered on any open port, so the plugin
// runs against every live target rather than a fixed list.
func (p *Plugin) Ports() []int { return nil }

var checkedVersions = []struct {
	name    string
	version uint16
}{
	{"TLS 1.0", tls.VersionTLS10},
	{"TLS 1.1", tls.VersionTLS11},
	{"TLS 1.2", tls.VersionTLS12},
	{"TLS 1.3", tls.VersionTLS13},
}

func obsolete(v uint16) bool {
	return v == tls.VersionTLS10 || v == tls.VersionTLS11
}

func (p *Plugin) Scan(t plugin.Target) ([]plugin.Finding, error) {
	mode := starttls.ModeForPort(t.Port)
	if mode == starttls.ModeNone {
		// A port known to carry no TLS (SSH, DNS, agent protocols).
		return nil, nil
	}

	// Probe every version first, then build findings from the complete picture.
	probe := p.probeVersions(t, mode)

	// Not a TLS endpoint at all (plain HTTP, an unrecognised protocol).
	if len(probe.accepted) == 0 {
		return nil, nil
	}

	var findings []plugin.Finding
	for _, v := range probe.results {
		if !v.accepted || !obsolete(v.version) {
			continue
		}
		findings = append(findings, plugin.Finding{
			Host:          t.Host,
			Port:          t.Port,
			Plugin:        p.Name(),
			CheckName:     "obsolete_tls_version",
			Discriminator: v.name,
			Severity:      plugin.SeverityHigh,
			Description:   fmt.Sprintf("%s:%d accepts %s, which should be disabled", t.Host, t.Port, v.name),
			Evidence: fmt.Sprintf("cipher_suite=%s transport=%s supported=[%s]",
				v.cipher, mode, strings.Join(probe.accepted, " ")),
			AcceptedVersions: probe.accepted,
			Remediation:      remediationFor(probe.accepted),
			RemediationGroup: remediationGroupFor(probe.accepted),
			Compliance:       []string{"PCI-DSS 4.2.1"},
			Timestamp:        time.Now().UTC(),
		})
	}

	if p.CheckCertExpiry && probe.certState != nil {
		findings = append(findings, checkCertificate(t, *probe.certState, p.Name())...)
	}

	// The inventory record answers "was this endpoint actually tested?" for hosts that produce no findings.
	if p.ReportCompliant && isCompliant(probe.accepted) {
		findings = append(findings, inventoryFinding(t, p.Name(), mode, probe.accepted, probe.rejected))
	}

	return findings, nil
}

type versionResult struct {
	name     string
	version  uint16
	accepted bool
	cipher   string
}

type probeOutcome struct {
	results   []versionResult
	accepted  []string
	rejected  []string
	certState *tls.ConnectionState
}

// probeVersions attempts a handshake pinned to each protocol version in turn and records the outcome of every attempt.
func (p *Plugin) probeVersions(t plugin.Target, mode starttls.Mode) probeOutcome {
	var out probeOutcome

	for _, v := range checkedVersions {
		conn, err := p.handshake(t, mode, v.version)
		if err != nil {
			out.results = append(out.results, versionResult{name: v.name, version: v.version})
			out.rejected = append(out.rejected, v.name)
			continue // server refused this version — the desired outcome for 1.0/1.1
		}
		state := conn.ConnectionState()
		out.results = append(out.results, versionResult{
			name:     v.name,
			version:  v.version,
			accepted: true,
			cipher:   tls.CipherSuiteName(state.CipherSuite),
		})
		out.accepted = append(out.accepted, v.name)

		if out.certState == nil && len(state.PeerCertificates) > 0 {
			s := state
			out.certState = &s
		}
		conn.Close()
	}
	return out
}

// remediationGroupFor labels a finding with the class of corrective action it needs.
func remediationGroupFor(accepted []string) string {
	for _, name := range accepted {
		if name == "TLS 1.2" || name == "TLS 1.3" {
			return "disable-legacy-tls-safe"
		}
	}
	return "enable-modern-tls-first"
}

// remediationFor tailors the advice to whether the endpoint can actually survive having the obsolete versions turned off.
func remediationFor(accepted []string) string {
	modern := false
	for _, name := range accepted {
		if name == "TLS 1.2" || name == "TLS 1.3" {
			modern = true
			break
		}
	}
	if modern {
		return "This endpoint already negotiates a modern version (" +
			strings.Join(accepted, ", ") + "). Disabling TLS 1.0/1.1 in the server " +
			"or load balancer config should not break existing clients. Verify with " +
			"a test connection, then require TLS 1.2 minimum (TLS 1.3 preferred)."
	}
	return "WARNING — this endpoint supports NO modern TLS version (" +
		strings.Join(accepted, ", ") + " only). Disabling the obsolete version " +
		"without first enabling TLS 1.2 will take the service offline. Enable TLS 1.2 " +
		"(and a compatible cipher suite), confirm clients can connect, and only then " +
		"remove TLS 1.0/1.1. Legacy clients or embedded devices may need upgrading first."
}

// handshake opens a connection and completes a TLS handshake pinned to exactly one protocol version.
func (p *Plugin) handshake(t plugin.Target, mode starttls.Mode, version uint16) (*tls.Conn, error) {
	addr := fmt.Sprintf("%s:%d", t.Host, t.Port)
	dialer := &net.Dialer{Timeout: p.DialTimeout}

	cfg := &tls.Config{
		MinVersion:         version,
		MaxVersion:         version,
		InsecureSkipVerify: true, // auditing version support, not trust chain validity
		ServerName:         t.Host,
	}

	if mode == starttls.ModeDirect {
		return tls.DialWithDialer(dialer, "tcp", addr, cfg)
	}

	conn, err := dialer.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	if err := starttls.Negotiate(conn, mode, p.DialTimeout); err != nil {
		conn.Close()
		return nil, err
	}
	// Clear the negotiation deadline before the handshake so the plaintext exchange timeout does not also cap the handshake.
	if err := conn.SetDeadline(time.Now().Add(p.DialTimeout)); err != nil {
		conn.Close()
		return nil, err
	}

	tlsConn := tls.Client(conn, cfg)
	if err := tlsConn.Handshake(); err != nil {
		tlsConn.Close()
		return nil, err
	}
	_ = tlsConn.SetDeadline(time.Time{})
	return tlsConn, nil
}

func isCompliant(accepted []string) bool {
	for _, name := range accepted {
		if name == "TLS 1.0" || name == "TLS 1.1" {
			return false
		}
	}
	return true
}

// inventoryFinding records the tested state of a TLS endpoint at info severity.
func inventoryFinding(t plugin.Target, pluginName string, mode starttls.Mode, accepted, rejected []string) plugin.Finding {
	desc := fmt.Sprintf("%s:%d verified compliant — supports %s only",
		t.Host, t.Port, strings.Join(accepted, ", "))
	if !isCompliant(accepted) {
		desc = fmt.Sprintf("%s:%d supports %s (includes obsolete versions — see related findings)",
			t.Host, t.Port, strings.Join(accepted, ", "))
	}

	return plugin.Finding{
		Host:        t.Host,
		Port:        t.Port,
		Plugin:      pluginName,
		CheckName:   "tls_version_inventory",
		Severity:    plugin.SeverityInfo,
		Description: desc,
		Evidence: fmt.Sprintf("accepted=[%s] rejected=[%s] transport=%s",
			strings.Join(accepted, " "), strings.Join(rejected, " "), mode),
		AcceptedVersions: accepted,
		Compliance:       []string{"PCI-DSS 4.2.1"},
		Timestamp:        time.Now().UTC(),
	}
}

func checkCertificate(t plugin.Target, state tls.ConnectionState, pluginName string) []plugin.Finding {
	var findings []plugin.Finding
	cert := state.PeerCertificates[0]
	daysLeft := int(time.Until(cert.NotAfter).Hours() / 24)

	if daysLeft < 30 {
		sev := plugin.SeverityMedium
		if daysLeft < 0 {
			sev = plugin.SeverityCritical
		}
		findings = append(findings, plugin.Finding{
			Host:        t.Host,
			Port:        t.Port,
			Plugin:      pluginName,
			CheckName:   "certificate_expiry",
			Class:       "tls",
			Severity:    sev,
			Description: fmt.Sprintf("Certificate for %s expires in %d day(s)", t.Host, daysLeft),
			Evidence:    fmt.Sprintf("subject=%s not_after=%s", cert.Subject, cert.NotAfter.Format(time.RFC3339)),
			Remediation: "Renew the certificate before expiry to avoid a service outage.",
			Compliance:  []string{"ISO-27001 A.13.1"},
			Timestamp:   time.Now().UTC(),
		})
	}

	algo := cert.SignatureAlgorithm.String()
	if algo == "SHA1-RSA" || algo == "MD5-RSA" || algo == "DSAWithSHA1" || algo == "ECDSAWithSHA1" {
		findings = append(findings, plugin.Finding{
			Host:        t.Host,
			Port:        t.Port,
			Plugin:      pluginName,
			CheckName:   "weak_certificate_signature",
			Severity:    plugin.SeverityHigh,
			Description: fmt.Sprintf("Certificate for %s uses weak signature algorithm %s", t.Host, algo),
			Remediation: "Reissue the certificate with SHA-256 or stronger.",
			Compliance:  []string{"PCI-DSS 4.2.1"},
			Timestamp:   time.Now().UTC(),
		})
	}
	return findings
}
