// Package config loads scanner.json and resolves it into concrete per-segment scan definitions.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"tlsvlanscanner/internal/scope"
)

// Config is the on-disk scanner configuration.
type Config struct {
	// Profiles are named port lists.
	Profiles map[string][]int `json:"profiles,omitempty"`

	// Defaults apply to every segment that does not override them.
	Defaults Settings `json:"defaults,omitempty"`

	// Scopes lists every segment to scan; each keeps its own results directory and history.
	Scopes []ScopeSpec `json:"scopes,omitempty"`

	// CIDR is the older single-range form; used when Scopes is empty.
	CIDR string `json:"cidr,omitempty"`

	// The fields below are the pre-Scopes flat form.
	Ports                []int `json:"ports,omitempty"`
	ProbePorts           []int `json:"probe_ports,omitempty"`
	Concurrency          int   `json:"concurrency,omitempty"`
	DiscoveryConcurrency int   `json:"discovery_concurrency,omitempty"`
	TimeoutSeconds       int   `json:"timeout_seconds,omitempty"`
	DiscoveryTimeoutMs   int   `json:"discovery_timeout_ms,omitempty"`

	// ReportCompliantEndpoints also records endpoints that pass, as positive evidence.
	ReportCompliantEndpoints bool `json:"report_compliant_endpoints,omitempty"`

	// HTMLDashboard also writes a static HTML report beside the JSON.
	HTMLDashboard bool `json:"html_dashboard,omitempty"`

	// Protocol checks beyond TLS. Cert-expiry is off by default (noise
	// on an isolated encrypted estate); the plaintext and SMB checks
	// are on by default because an exposed telnet or SMBv1 is always
	// worth surfacing.
	CheckCertExpiry bool  `json:"check_cert_expiry,omitempty"`
	CheckPlaintext  *bool `json:"check_plaintext,omitempty"`
	CheckSMB        *bool `json:"check_smb,omitempty"`

	ResultsDir string      `json:"results_dir,omitempty"`
	Exceptions []Exception `json:"exceptions,omitempty"`
}

// Settings are the scan parameters that can be set on defaults and overridden per segment.
type Settings struct {
	Profile     string `json:"profile,omitempty"`
	Ports       []int  `json:"ports,omitempty"`
	ProbePorts  []int  `json:"probe_ports,omitempty"`
	Concurrency int    `json:"concurrency,omitempty"`
	// DiscoveryConcurrency can be much higher than Concurrency.
	DiscoveryConcurrency int `json:"discovery_concurrency,omitempty"`
	TimeoutSeconds       int `json:"timeout_seconds,omitempty"`
	DiscoveryTimeoutMs   int `json:"discovery_timeout_ms,omitempty"`
}

// ScopeSpec is one segment.
type ScopeSpec struct {
	Settings

	Name string `json:"name,omitempty"`
	CIDR string `json:"cidr"`

	// Zone groups segments for compliance (cde, dmz, internal, management).
	Zone string `json:"zone,omitempty"`
	// Owner is who a finding on this segment should reach.
	Owner string `json:"owner,omitempty"`
	// Tags let a subset be selected on the command line (e.g.
	Tags []string `json:"tags,omitempty"`
	// Enabled defaults to true; false parks a segment without deleting it.
	Enabled *bool `json:"enabled,omitempty"`
}

// Exception is an accepted-risk host/port that scans skip until ExpiresAt, which forces periodic re-review.
type Exception struct {
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Reason    string `json:"reason"`
	ExpiresAt string `json:"expires_at"` // RFC3339 timestamp
}

// Resolved is one segment with every setting made concrete.
type Resolved struct {
	Scope scope.Scope

	Zone  string
	Owner string
	Tags  []string

	ProbePorts           []int
	Concurrency          int
	DiscoveryConcurrency int
	Timeout              time.Duration
	DiscoveryTimeout     time.Duration
}

// Built-in fallbacks, used when neither a scope, the defaults, nor the flat form specifies a value.
const (
	defaultConcurrency          = 10
	defaultDiscoveryConcurrency = 20
	defaultTimeoutSeconds       = 5
	defaultDiscoveryTimeoutMs   = 2000
)

var defaultProbePorts = []int{443, 80, 22, 8443}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	dec := json.NewDecoder(strings.NewReader(string(data)))
	// Reject unknown fields: a mistyped key would silently change what gets scanned.
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &cfg, nil
}

// Filter selects a subset of segments to run.
type Filter struct {
	Names           []string
	Tags            []string
	Zones           []string
	IncludeDisabled bool
}

// Empty reports whether the filter selects everything.
func (f Filter) Empty() bool {
	return len(f.Names) == 0 && len(f.Tags) == 0 && len(f.Zones) == 0
}

// Resolve applies inheritance and the filter to produce the segments that will actually be scanned.
func (c *Config) Resolve(f Filter) ([]Resolved, error) {
	specs := c.Scopes
	if len(specs) == 0 {
		if c.CIDR == "" {
			return nil, errors.New(`config defines neither "scopes" nor "cidr"`)
		}
		specs = []ScopeSpec{{CIDR: c.CIDR}}
	}

	seenName := make(map[string]string, len(specs))
	seenScope := make(map[string]string, len(specs))
	var out []Resolved
	var skippedDisabled, skippedFilter int

	for i, spec := range specs {
		label := spec.Name
		if label == "" {
			label = spec.CIDR
		}

		if !spec.enabled() && !f.IncludeDisabled {
			skippedDisabled++
			continue
		}

		ports, err := c.resolvePorts(spec)
		if err != nil {
			return nil, fmt.Errorf("scope %d (%s): %w", i+1, label, err)
		}

		s, err := scope.New(spec.Name, spec.CIDR, ports)
		if err != nil {
			return nil, fmt.Errorf("scope %d (%s): %w", i+1, label, err)
		}

		// Two segments writing to one directory would interleave their histories, so reject it.
		if prev, dup := seenName[s.Name]; dup {
			return nil, fmt.Errorf(
				"scopes %q and %q both resolve to the name %q; give one an explicit \"name\"",
				prev, spec.CIDR, s.Name)
		}
		seenName[s.Name] = spec.CIDR

		// Same range and ports under two names scans one thing twice.
		if prev, dup := seenScope[s.Fingerprint]; dup {
			return nil, fmt.Errorf(
				"scopes %q and %q cover the same range and ports (%s); remove one or narrow its ports",
				prev, s.Name, s.CIDR)
		}
		seenScope[s.Fingerprint] = s.Name

		if !f.matches(spec, s.Name) {
			skippedFilter++
			continue
		}

		out = append(out, Resolved{
			Scope:                s,
			Zone:                 strings.TrimSpace(spec.Zone),
			Owner:                strings.TrimSpace(spec.Owner),
			Tags:                 spec.Tags,
			ProbePorts:           c.pick(spec.ProbePorts, c.Defaults.ProbePorts, c.ProbePorts, defaultProbePorts),
			Concurrency:          c.pickInt(spec.Concurrency, c.Defaults.Concurrency, c.Concurrency, defaultConcurrency),
			DiscoveryConcurrency: c.pickInt(spec.DiscoveryConcurrency, c.Defaults.DiscoveryConcurrency, c.DiscoveryConcurrency, defaultDiscoveryConcurrency),
			Timeout:              time.Duration(c.pickInt(spec.TimeoutSeconds, c.Defaults.TimeoutSeconds, c.TimeoutSeconds, defaultTimeoutSeconds)) * time.Second,
			DiscoveryTimeout:     time.Duration(c.pickInt(spec.DiscoveryTimeoutMs, c.Defaults.DiscoveryTimeoutMs, c.DiscoveryTimeoutMs, defaultDiscoveryTimeoutMs)) * time.Millisecond,
		})
	}

	if len(out) == 0 {
		switch {
		case skippedFilter > 0:
			return nil, fmt.Errorf("no scope matched the filter (%d skipped by filter, %d disabled)",
				skippedFilter, skippedDisabled)
		case skippedDisabled > 0:
			return nil, fmt.Errorf("every configured scope is disabled (%d); use -all to include them",
				skippedDisabled)
		default:
			return nil, errors.New("no scopes configured")
		}
	}
	return out, nil
}

// resolvePorts precedence: explicit ports, then profile, then defaults, then the flat form.
func (c *Config) resolvePorts(spec ScopeSpec) ([]int, error) {
	if len(spec.Ports) > 0 {
		return spec.Ports, nil
	}
	if spec.Profile != "" {
		ports, ok := c.Profiles[spec.Profile]
		if !ok {
			return nil, fmt.Errorf("unknown profile %q (defined: %s)",
				spec.Profile, c.profileNames())
		}
		if len(ports) == 0 {
			return nil, fmt.Errorf("profile %q lists no ports", spec.Profile)
		}
		return ports, nil
	}
	if len(c.Defaults.Ports) > 0 {
		return c.Defaults.Ports, nil
	}
	if c.Defaults.Profile != "" {
		ports, ok := c.Profiles[c.Defaults.Profile]
		if !ok {
			return nil, fmt.Errorf("defaults reference unknown profile %q (defined: %s)",
				c.Defaults.Profile, c.profileNames())
		}
		return ports, nil
	}
	if len(c.Ports) > 0 {
		return c.Ports, nil
	}
	// Scanning nothing would report a falsely clean segment.
	return nil, errors.New(`no ports configured; set "ports" or a "profile"`)
}

func (c *Config) profileNames() string {
	if len(c.Profiles) == 0 {
		return "none"
	}
	names := make([]string, 0, len(c.Profiles))
	for n := range c.Profiles {
		names = append(names, n)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

func (c *Config) pick(choices ...[]int) []int {
	for _, v := range choices {
		if len(v) > 0 {
			return v
		}
	}
	return nil
}

func (c *Config) pickInt(choices ...int) int {
	for _, v := range choices {
		if v > 0 {
			return v
		}
	}
	return 0
}

func (s ScopeSpec) enabled() bool {
	return s.Enabled == nil || *s.Enabled
}

func (f Filter) matches(spec ScopeSpec, resolvedName string) bool {
	if f.Empty() {
		return true
	}
	for _, n := range f.Names {
		if strings.EqualFold(n, resolvedName) || strings.EqualFold(n, spec.Name) {
			return true
		}
	}
	for _, z := range f.Zones {
		if strings.EqualFold(z, spec.Zone) {
			return true
		}
	}
	for _, want := range f.Tags {
		for _, have := range spec.Tags {
			if strings.EqualFold(want, have) {
				return true
			}
		}
	}
	return false
}

// ResultsDirOrDefault is the root under which each scope gets its own subdirectory.
func (c *Config) ResultsDirOrDefault() string {
	if c.ResultsDir == "" {
		return "results"
	}
	return c.ResultsDir
}

// ExceptionSet builds a lookup that ignores expired exceptions.
func (c *Config) ExceptionSet() *ExceptionSet {
	set := &ExceptionSet{active: make(map[string]bool)}
	now := time.Now()
	for _, e := range c.Exceptions {
		if e.ExpiresAt != "" {
			if exp, err := time.Parse(time.RFC3339, e.ExpiresAt); err == nil && exp.Before(now) {
				continue // expired
			}
		}
		set.active[key(e.Host, e.Port)] = true
	}
	return set
}

type ExceptionSet struct {
	active map[string]bool
}

func (s *ExceptionSet) Contains(host string, port int) bool {
	return s.active[key(host, port)]
}

func key(host string, port int) string {
	return host + ":" + strconv.Itoa(port)
}

// PlaintextEnabled reports whether the telnet/FTP check runs. It
// defaults on: an exposed cleartext service is always worth surfacing,
// so it is only skipped when explicitly disabled.
func (c *Config) PlaintextEnabled() bool {
	return c.CheckPlaintext == nil || *c.CheckPlaintext
}

// SMBEnabled reports whether the SMBv1 check runs. Defaults on for the
// same reason.
func (c *Config) SMBEnabled() bool {
	return c.CheckSMB == nil || *c.CheckSMB
}
