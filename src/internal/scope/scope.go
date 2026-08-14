// Package scope identifies what a scan covered.
package scope

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

type Scope struct {
	Name string `json:"name"`
	CIDR string `json:"cidr"`
	// Ports are part of the identity.
	Ports       []int  `json:"ports"`
	Fingerprint string `json:"fingerprint"`
}

// New normalises the range, derives a directory-safe name, and computes the fingerprint used to decide comparability.
func New(name, cidr string, ports []int) (Scope, error) {
	network, err := normaliseCIDR(cidr)
	if err != nil {
		return Scope{}, err
	}

	sorted := append([]int(nil), ports...)
	sort.Ints(sorted)

	s := Scope{
		Name:  strings.TrimSpace(name),
		CIDR:  network,
		Ports: sorted,
	}
	if s.Name == "" {
		s.Name = deriveName(network)
	}
	s.Name = sanitise(s.Name)
	s.Fingerprint = fingerprint(network, sorted)
	return s, nil
}

// normaliseCIDR reduces an address to its network.
func normaliseCIDR(cidr string) (string, error) {
	cidr = strings.TrimSpace(cidr)
	if cidr == "" {
		return "", fmt.Errorf("no network range configured")
	}
	if strings.Contains(cidr, "CHANGE-ME") {
		return "", fmt.Errorf("the placeholder range %q has not been replaced with a real network", cidr)
	}
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return "", fmt.Errorf("invalid network range %q: %w", cidr, err)
	}
	return network.String(), nil
}

func fingerprint(network string, sortedPorts []int) string {
	parts := make([]string, 0, len(sortedPorts))
	for _, p := range sortedPorts {
		parts = append(parts, strconv.Itoa(p))
	}
	sum := sha256.Sum256([]byte(network + "|" + strings.Join(parts, ",")))
	return hex.EncodeToString(sum[:])[:12]
}

func deriveName(network string) string {
	return strings.ReplaceAll(network, "/", "_")
}

// sanitise strips anything that would be unsafe in a directory name.
func sanitise(name string) string {
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-', r == '_', r == '.':
			b.WriteRune(r)
		case r == ' ':
			b.WriteRune('-')
		}
	}
	out := strings.Trim(b.String(), ".-_")
	if out == "" {
		return "scope"
	}
	return out
}

// Matches reports whether a previous scan is comparable with this one.
func (s Scope) Matches(other Scope) bool {
	return s.Fingerprint != "" && s.Fingerprint == other.Fingerprint
}

func (s Scope) Describe() string {
	return fmt.Sprintf("%s (%s, %d port(s))", s.Name, s.CIDR, len(s.Ports))
}
