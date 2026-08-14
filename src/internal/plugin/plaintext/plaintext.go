// Package plaintext flags services that carry data in the clear —
// telnet and FTP — on a network that should not expose them. Unlike a
// TLS finding, there is no "version" to grade: the protocol either
// answers or it does not, and if it does, that is the finding.
package plaintext

import (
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

func New() *Plugin { return &Plugin{DialTimeout: 4 * time.Second} }

func (p *Plugin) Name() string { return "plaintext-protocol-scanner" }

// Ports lists the cleartext services worth checking. 23 is telnet, 2323
// a common alternate; 21 is FTP's control channel.
func (p *Plugin) Ports() []int { return []int{23, 2323, 21} }

type service struct {
	name        string
	compliance  []string
	remediation string
	// confirm reads the opening bytes a real server of this kind sends,
	// so an open port running something else is not mislabelled.
	confirm func([]byte) bool
	// probe is sent when the server says nothing on connect. Some
	// telnet daemons wait for the client to negotiate first.
	probe []byte
}

var services = map[int]service{
	23:   telnet,
	2323: telnet,
	21:   ftp,
}

var telnet = service{
	name:        "telnet",
	compliance:  []string{"PCI-DSS 2.2.7", "CIS 4.1"},
	remediation: "Disable telnet and use SSH instead. Telnet sends credentials and commands in clear text, so anyone on the path can read them.",
	// Telnet servers open with IAC (0xFF) option negotiation.
	confirm: func(b []byte) bool { return len(b) > 0 && b[0] == 0xFF },
	// IAC DO SUPPRESS-GO-AHEAD, IAC WILL TERMINAL-TYPE: the opening a
	// real telnet client sends. A telnet daemon answers with its own
	// IAC options; anything else does not.
	probe: []byte{255, 253, 3, 255, 251, 24},
}

var ftp = service{
	name:        "ftp",
	compliance:  []string{"PCI-DSS 2.2.7"},
	remediation: "Disable plain FTP and use SFTP or FTPS. FTP sends credentials and files in clear text.",
	// FTP servers open with a 3-digit reply, typically "220 ".
	confirm: func(b []byte) bool { return len(b) >= 3 && b[0] == '2' && b[1] == '2' && b[2] == '0' },
}

func (p *Plugin) Scan(t plugin.Target) ([]plugin.Finding, error) {
	svc, ok := services[t.Port]
	if !ok {
		return nil, nil
	}

	addr := net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
	conn, err := net.DialTimeout("tcp", addr, p.DialTimeout)
	if err != nil {
		return nil, nil // not reachable; nothing to report
	}
	defer conn.Close()

	// Try to confirm the protocol, but do not depend on it. Telnet
	// daemons vary: some announce themselves, some wait for the client,
	// and some behind tcpwrappers say nothing at all. What matters for
	// compliance is that the port is reachable — a listening telnet
	// port is the finding whether or not it completes a handshake.
	banner, confirmed := p.identify(conn, svc)

	evidence := fmt.Sprintf("tcp/%d reachable", t.Port)
	if confirmed {
		evidence += fmt.Sprintf("; protocol confirmed, banner=%q", printable(banner))
	} else if len(banner) > 0 {
		evidence += fmt.Sprintf("; banner=%q (not recognised as %s)", printable(banner), svc.name)
	} else {
		evidence += "; service did not announce itself, port identified by number"
	}

	desc := fmt.Sprintf("%s:%d is running %s, which sends data in clear text",
		t.Host, t.Port, strings.ToUpper(svc.name))
	if !confirmed {
		desc = fmt.Sprintf("%s:%d has the %s port open, which should not be reachable",
			t.Host, t.Port, strings.ToUpper(svc.name))
	}

	return []plugin.Finding{{
		Host:        t.Host,
		Port:        t.Port,
		Plugin:      p.Name(),
		CheckName:   "cleartext_" + svc.name,
		Class:       "plaintext",
		Severity:    plugin.SeverityHigh,
		Description: desc,
		Evidence:    evidence,
		Remediation: svc.remediation,
		Compliance:  svc.compliance,
		Timestamp:   time.Now().UTC(),
	}}, nil
}

// identify reads whatever the service offers and reports whether it
// looks like the expected protocol. It listens first, then nudges the
// connection for daemons that expect the client to open.
func (p *Plugin) identify(conn net.Conn, svc service) ([]byte, bool) {
	half := p.DialTimeout / 2
	buf := make([]byte, 128)

	conn.SetReadDeadline(time.Now().Add(half))
	if n, _ := conn.Read(buf); n > 0 {
		return buf[:n], svc.confirm(buf[:n])
	}

	if svc.probe == nil {
		return nil, false
	}
	conn.SetWriteDeadline(time.Now().Add(half))
	if _, err := conn.Write(svc.probe); err != nil {
		return nil, false
	}
	conn.SetReadDeadline(time.Now().Add(half))
	if n, _ := conn.Read(buf); n > 0 {
		return buf[:n], svc.confirm(buf[:n])
	}
	return nil, false
}

// printable trims a raw banner to something safe to store in a report.
func printable(b []byte) string {
	var out strings.Builder
	for _, c := range b {
		if c >= 0x20 && c < 0x7f {
			out.WriteByte(c)
		}
		if out.Len() >= 40 {
			break
		}
	}
	return strings.TrimSpace(out.String())
}
