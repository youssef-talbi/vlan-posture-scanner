package plugin

import (
	"fmt"
	"time"
)

// Target is one host:port endpoint found during discovery.
type Target struct {
	Host    string `json:"host"`
	Port    int    `json:"port"`
	Service string `json:"service,omitempty"`
}

type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// Finding is the shape every plugin returns.
type Finding struct {
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Plugin    string `json:"plugin"`
	CheckName string `json:"check"`

	// Class tells the dashboard how to read a finding:
	//   "tls"        obsolete TLS version — has a version strip and
	//                safe-vs-outage remediation
	//   "plaintext"  an unencrypted protocol that should not be exposed
	//                (telnet, ftp) — binary: present or not
	//   "vuln"       a specific named vulnerability (MS17-010) — patch
	// A plugin sets this once; everything downstream stays generic.
	Class string `json:"class,omitempty"`

	// Discriminator separates issues that share a host.
	Discriminator string   `json:"discriminator,omitempty"`
	Severity      Severity `json:"severity"`
	Description   string   `json:"description"`
	Evidence      string   `json:"evidence,omitempty"`

	// AcceptedVersions records every version the endpoint accepted, not just the offending one.
	AcceptedVersions []string `json:"acceptedVersions,omitempty"`
	Remediation      string   `json:"remediation,omitempty"`
	Compliance       []string `json:"compliance,omitempty"`

	// RemediationGroup ties together findings fixed by one action.
	RemediationGroup string    `json:"remediationGroup,omitempty"`
	Timestamp        time.Time `json:"timestamp"`

	// Filled in by the delta comparison, not by plugins.
	Status    string    `json:"status,omitempty"`
	FirstSeen time.Time `json:"firstSeen,omitempty"`
	DaysOpen  int       `json:"daysOpen"`
}

const (
	StatusNew        = "new"
	StatusPersisting = "persisting"
	StatusFixed      = "fixed"
)

// Key identifies a finding across scans; the same key in two consecutive scans is the same issue.
func (f Finding) Key() string {
	k := fmt.Sprintf("%s:%d|%s", f.Host, f.Port, f.CheckName)
	if f.Discriminator != "" {
		k += "|" + f.Discriminator
	}
	return k
}

// Plugin is the one interface a security check implements. Ports
// declares which ports the check is meaningful on, so a telnet plugin
// is never run against 443 and the TLS plugin is never wasted on 23.
// An empty slice means "every open port" — the TLS plugin uses that,
// since TLS can appear anywhere.
type Plugin interface {
	Name() string
	Ports() []int
	Scan(t Target) ([]Finding, error)
}

// AppliesTo reports whether a plugin should run against a port. A
// plugin with no declared ports applies everywhere.
func AppliesTo(p Plugin, port int) bool {
	ports := p.Ports()
	if len(ports) == 0 {
		return true
	}
	for _, pp := range ports {
		if pp == port {
			return true
		}
	}
	return false
}
