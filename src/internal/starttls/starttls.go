// Package starttls handles protocols that do not begin with a TLS handshake.
package starttls

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"
)

// Mode identifies which negotiation a port requires.
type Mode int

const (
	ModeDirect Mode = iota // TLS from the first byte (HTTPS, LDAPS, IMAPS...)
	ModeSMTP
	ModeIMAP
	ModePOP3
	ModePostgres
	ModeNone // known plaintext protocol with no TLS upgrade path
)

func (m Mode) String() string {
	switch m {
	case ModeSMTP:
		return "smtp-starttls"
	case ModeIMAP:
		return "imap-starttls"
	case ModePOP3:
		return "pop3-stls"
	case ModePostgres:
		return "postgres-sslrequest"
	case ModeNone:
		return "plaintext"
	default:
		return "direct-tls"
	}
}

// ModeForPort maps a port to its negotiation style.
func ModeForPort(port int) Mode {
	switch port {
	case 25, 587, 2525:
		return ModeSMTP
	case 143:
		return ModeIMAP
	case 110:
		return ModePOP3
	case 5432:
		return ModePostgres
	case 22, 23, 53, 123, 161, 10050, 10051:
		return ModeNone
	default:
		return ModeDirect
	}
}

// Negotiate performs the plaintext upgrade exchange for the given mode.
func Negotiate(conn net.Conn, mode Mode, timeout time.Duration) error {
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	switch mode {
	case ModeSMTP:
		return negotiateSMTP(conn)
	case ModeIMAP:
		return negotiateIMAP(conn)
	case ModePOP3:
		return negotiatePOP3(conn)
	case ModePostgres:
		return negotiatePostgres(conn)
	case ModeDirect:
		return nil
	default:
		return fmt.Errorf("no TLS upgrade path for this protocol")
	}
}

// negotiateSMTP.
func negotiateSMTP(conn net.Conn) error {
	r := bufio.NewReader(conn)

	if err := expectSMTPCode(r, "220"); err != nil {
		return fmt.Errorf("smtp greeting: %w", err)
	}
	if _, err := fmt.Fprintf(conn, "EHLO tls-scanner\r\n"); err != nil {
		return err
	}

	// EHLO returns a multiline reply: continuation lines use "250-", the final line uses "250 ".
	advertised := false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return fmt.Errorf("smtp ehlo: %w", err)
		}
		if strings.Contains(strings.ToUpper(line), "STARTTLS") {
			advertised = true
		}
		if len(line) >= 4 && line[3] == ' ' {
			break // final line of the reply
		}
		if len(line) < 4 {
			break
		}
	}
	if !advertised {
		return fmt.Errorf("server does not advertise STARTTLS")
	}

	if _, err := fmt.Fprintf(conn, "STARTTLS\r\n"); err != nil {
		return err
	}
	if err := expectSMTPCode(r, "220"); err != nil {
		return fmt.Errorf("smtp starttls: %w", err)
	}
	return nil
}

func expectSMTPCode(r *bufio.Reader, code string) error {
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return err
		}
		if len(line) < 3 {
			return fmt.Errorf("malformed reply %q", strings.TrimSpace(line))
		}
		if !strings.HasPrefix(line, code) {
			return fmt.Errorf("expected %s, got %q", code, strings.TrimSpace(line))
		}
		if len(line) >= 4 && line[3] == '-' {
			continue // continuation line
		}
		return nil
	}
}

// negotiateIMAP: read the untagged greeting, issue a tagged STARTTLS, wait for the tagged OK.
func negotiateIMAP(conn net.Conn) error {
	r := bufio.NewReader(conn)

	greeting, err := r.ReadString('\n')
	if err != nil {
		return fmt.Errorf("imap greeting: %w", err)
	}
	if !strings.HasPrefix(greeting, "* OK") && !strings.HasPrefix(greeting, "* PREAUTH") {
		return fmt.Errorf("unexpected imap greeting %q", strings.TrimSpace(greeting))
	}

	if _, err := fmt.Fprintf(conn, "a001 STARTTLS\r\n"); err != nil {
		return err
	}
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return fmt.Errorf("imap starttls: %w", err)
		}
		if strings.HasPrefix(line, "a001 ") {
			if strings.HasPrefix(line, "a001 OK") {
				return nil
			}
			return fmt.Errorf("imap starttls refused: %q", strings.TrimSpace(line))
		}
		// untagged responses before the tagged reply are normal
	}
}

// negotiatePOP3: read the +OK greeting, issue STLS, wait for +OK.
func negotiatePOP3(conn net.Conn) error {
	r := bufio.NewReader(conn)

	greeting, err := r.ReadString('\n')
	if err != nil {
		return fmt.Errorf("pop3 greeting: %w", err)
	}
	if !strings.HasPrefix(greeting, "+OK") {
		return fmt.Errorf("unexpected pop3 greeting %q", strings.TrimSpace(greeting))
	}

	if _, err := fmt.Fprintf(conn, "STLS\r\n"); err != nil {
		return err
	}
	resp, err := r.ReadString('\n')
	if err != nil {
		return fmt.Errorf("pop3 stls: %w", err)
	}
	if !strings.HasPrefix(resp, "+OK") {
		return fmt.Errorf("pop3 stls refused: %q", strings.TrimSpace(resp))
	}
	return nil
}

// negotiatePostgres sends the SSLRequest packet defined by the PostgreSQL frontend/backend protocol.
func negotiatePostgres(conn net.Conn) error {
	const sslRequestCode = 80877103

	packet := make([]byte, 8)
	binary.BigEndian.PutUint32(packet[0:4], 8)
	binary.BigEndian.PutUint32(packet[4:8], sslRequestCode)

	if _, err := conn.Write(packet); err != nil {
		return fmt.Errorf("postgres sslrequest: %w", err)
	}

	resp := make([]byte, 1)
	if _, err := conn.Read(resp); err != nil {
		return fmt.Errorf("postgres sslrequest reply: %w", err)
	}
	switch resp[0] {
	case 'S':
		return nil
	case 'N':
		return fmt.Errorf("server has TLS disabled")
	default:
		return fmt.Errorf("unexpected sslrequest reply byte %q", resp[0])
	}
}
