package webui

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// configDoc is the editable view of scanner.json the dashboard works with.
type configDoc struct {
	Profiles map[string][]int         `json:"profiles,omitempty"`
	Defaults map[string]interface{}   `json:"defaults,omitempty"`
	Scopes   []map[string]interface{} `json:"scopes,omitempty"`
	// raw preserves any top-level keys the dashboard does not manage.
	raw map[string]json.RawMessage `json:"-"`
}

// segmentForm is what the dashboard sends when adding or editing a segment.
type segmentForm struct {
	Name    string `json:"name"`
	CIDR    string `json:"cidr"`
	Profile string `json:"profile,omitempty"`
	// Ports is a custom, comma-separated list for a one-off segment that doesn't fit a profile (e.g.
	Ports       string `json:"ports,omitempty"`
	Zone        string `json:"zone,omitempty"`
	Owner       string `json:"owner,omitempty"`
	Tags        string `json:"tags,omitempty"` // comma-separated in the form
	Concurrency int    `json:"concurrency,omitempty"`
	TimeoutSecs int    `json:"timeoutSeconds,omitempty"`
	Enabled     bool   `json:"enabled"`
}

// segmentView is what the dashboard receives for the editor.
type segmentView struct {
	Name        string   `json:"name"`
	CIDR        string   `json:"cidr"`
	Profile     string   `json:"profile"`
	Ports       []int    `json:"ports"`
	Zone        string   `json:"zone"`
	Owner       string   `json:"owner"`
	Tags        []string `json:"tags"`
	Concurrency int      `json:"concurrency"`
	TimeoutSecs int      `json:"timeoutSeconds"`
	Enabled     bool     `json:"enabled"`
}

// profileInfo describes a profile for the dashboard dropdown.
type profileInfo struct {
	Name        string `json:"name"`
	Ports       []int  `json:"ports"`
	Description string `json:"description"`
}

type configPayload struct {
	Profiles []profileInfo `json:"profiles"`
	// DefaultPorts is what a segment scans when it names no profile.
	DefaultPorts []int         `json:"defaultPorts"`
	Segments     []segmentView `json:"segments"`
	Path         string        `json:"path"`
}

// loadConfigDoc reads scanner.json preserving unknown top-level keys.
func loadConfigDoc(path string) (*configDoc, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("config is not valid JSON: %w", err)
	}

	doc := &configDoc{raw: raw}
	if v, ok := raw["profiles"]; ok {
		json.Unmarshal(v, &doc.Profiles)
	}
	if v, ok := raw["defaults"]; ok {
		json.Unmarshal(v, &doc.Defaults)
	}
	if v, ok := raw["scopes"]; ok {
		json.Unmarshal(v, &doc.Scopes)
	}
	return doc, nil
}

func (d *configDoc) payload(path string) configPayload {
	out := configPayload{Path: path}

	names := make([]string, 0, len(d.Profiles))
	for name := range d.Profiles {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		ports := d.Profiles[name]
		out.Profiles = append(out.Profiles, profileInfo{
			Name:        name,
			Ports:       ports,
			Description: describePorts(ports),
		})
	}

	// Resolve what "default" means: explicit default ports, or the default profile's ports.
	if dp, ok := d.Defaults["ports"].([]interface{}); ok {
		for _, p := range dp {
			out.DefaultPorts = append(out.DefaultPorts, intOf(p))
		}
	} else if dprof, ok := d.Defaults["profile"].(string); ok {
		out.DefaultPorts = d.Profiles[dprof]
	}

	for _, sc := range d.Scopes {
		out.Segments = append(out.Segments, scopeToView(sc))
	}
	return out
}

// portMeaning maps well-known ports to what an operator would recognise them as.
var portMeaning = map[int]string{
	443:  "HTTPS",
	8443: "HTTPS admin",
	80:   "HTTP",
	25:   "SMTP",
	587:  "SMTP submission",
	465:  "SMTPS",
	993:  "IMAPS",
	995:  "POP3S",
	143:  "IMAP+STARTTLS",
	110:  "POP3+STARTTLS",
	636:  "LDAPS",
	3269: "LDAP global catalog",
	5432: "PostgreSQL",
	3306: "MySQL",
	1433: "SQL Server",
	5671: "AMQPS",
	6379: "Redis",
	9443: "HTTPS alt",
}

// describePorts turns a port list into a short readable summary, e.g.
func describePorts(ports []int) string {
	if len(ports) == 0 {
		return ""
	}
	seen := map[string]bool{}
	var names []string
	for _, p := range ports {
		if m, ok := portMeaning[p]; ok {
			if !seen[m] {
				names = append(names, m)
				seen[m] = true
			}
		}
	}
	if len(names) == 0 {
		return ""
	}
	return strings.Join(names, ", ")
}

func scopeToView(m map[string]interface{}) segmentView {
	v := segmentView{Enabled: true}
	v.Name = str(m["name"])
	v.CIDR = str(m["cidr"])
	v.Profile = str(m["profile"])
	if ports, ok := m["ports"].([]interface{}); ok {
		for _, p := range ports {
			v.Ports = append(v.Ports, intOf(p))
		}
	}
	v.Zone = str(m["zone"])
	v.Owner = str(m["owner"])
	v.Concurrency = intOf(m["concurrency"])
	v.TimeoutSecs = intOf(m["timeout_seconds"])
	if e, ok := m["enabled"].(bool); ok {
		v.Enabled = e
	}
	if tags, ok := m["tags"].([]interface{}); ok {
		for _, t := range tags {
			if s := str(t); s != "" {
				v.Tags = append(v.Tags, s)
			}
		}
	}
	return v
}

// formToScope builds the map written back to the file.
func formToScope(f segmentForm) map[string]interface{} {
	m := map[string]interface{}{
		"name": strings.TrimSpace(f.Name),
		"cidr": strings.TrimSpace(f.CIDR),
	}
	// Custom ports win over a profile, mirroring the config precedence.
	if ports := parsePorts(f.Ports); len(ports) > 0 {
		m["ports"] = ports
	} else if p := strings.TrimSpace(f.Profile); p != "" {
		m["profile"] = p
	}
	if z := strings.TrimSpace(f.Zone); z != "" {
		m["zone"] = z
	}
	if o := strings.TrimSpace(f.Owner); o != "" {
		m["owner"] = o
	}
	if tags := parseTags(f.Tags); len(tags) > 0 {
		m["tags"] = tags
	}
	if f.Concurrency > 0 {
		m["concurrency"] = f.Concurrency
	}
	if f.TimeoutSecs > 0 {
		m["timeout_seconds"] = f.TimeoutSecs
	}
	// enabled is only written when false; true is the default and writing it would just add noise.
	if !f.Enabled {
		m["enabled"] = false
	}
	return m
}

// parsePorts reads a comma or space separated port list.
func parsePorts(s string) []int {
	var out []int
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ' ' || r == ';'
	})
	for _, f := range fields {
		n, err := strconv.Atoi(strings.TrimSpace(f))
		if err == nil && n > 0 && n <= 65535 {
			out = append(out, n)
		}
	}
	return out
}

func parseTags(s string) []interface{} {
	var out []interface{}
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// save writes the document back atomically, preserving unmanaged keys.
func (d *configDoc) save(path string) error {
	// Rebuild the raw map so unmanaged keys survive, then overwrite the three the dashboard owns.
	out := map[string]json.RawMessage{}
	for k, v := range d.raw {
		out[k] = v
	}
	if err := setRaw(out, "profiles", d.Profiles); err != nil {
		return err
	}
	if err := setRaw(out, "scopes", d.Scopes); err != nil {
		return err
	}
	if d.Defaults != nil {
		if err := setRaw(out, "defaults", d.Defaults); err != nil {
			return err
		}
	}

	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}

	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0640); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Clean(path))
}

func setRaw(m map[string]json.RawMessage, key string, v interface{}) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	m[key] = b
	return nil
}

// helpers for the loosely-typed config maps

func str(v interface{}) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func intOf(v interface{}) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	}
	return 0
}
