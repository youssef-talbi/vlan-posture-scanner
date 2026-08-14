// Package webui serves a local view of scan results.
package webui

import (
	"embed"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed app.html
var assets embed.FS

// Server serves the viewer from a results directory.
type Server struct {
	ResultsDir string
	Port       int
	// ConfigPath and Runner are set only when the viewer is allowed to edit config and trigger scans.
	ConfigPath string
	Runner     ScanRunner

	writes *writeGuard
	run    *runState
}

// ListenAndServe starts the viewer.
func (s *Server) ListenAndServe() error {
	if s.Port == 0 {
		s.Port = defaultPort
	}
	addr := fmt.Sprintf("127.0.0.1:%d", s.Port)

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("could not listen on %s: %w", addr, err)
	}

	if s.writes == nil {
		s.writes = newWriteGuard()
	}
	if s.run == nil {
		s.run = &runState{}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/overview", s.handleOverview)
	mux.HandleFunc("/api/segment", s.handleSegment)
	mux.HandleFunc("/api/segment/csv", s.handleSegmentCSV)
	// Editing and scanning are available only when a config and a runner were wired in.
	mux.HandleFunc("/api/config", s.handleConfig)
	mux.HandleFunc("/api/segment/save", s.handleSaveSegment)
	mux.HandleFunc("/api/segment/delete", s.handleDeleteSegment)
	mux.HandleFunc("/api/scan", s.handleScan)
	mux.HandleFunc("/api/scan/stop", s.handleScanStop)

	srv := &http.Server{
		Handler:           guard(mux),
		ReadHeaderTimeout: 5 * time.Second,
	}

	fmt.Printf("\nTLS posture viewer\n")
	fmt.Printf("  reading   %s\n", s.ResultsDir)
	fmt.Printf("  open      http://%s\n\n", addr)
	if s.Runner != nil && s.ConfigPath != "" {
		fmt.Printf("  mode      scan and edit enabled (local session)\n")
	} else {
		fmt.Printf("  mode      read-only\n")
	}
	fmt.Printf("\nPress Ctrl+C to stop.\n")

	return srv.Serve(ln)
}

// defaultPort is high and unremarkable; the viewer is meant to be opened by the person who started it.
const defaultPort = 8087

// writePaths are the only endpoints permitted to accept POST.
var writePaths = map[string]bool{
	"/api/scan":           true,
	"/api/scan/stop":      true,
	"/api/segment/save":   true,
	"/api/segment/delete": true,
}

// guard applies the checks common to every request.
func guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		isWrite := writePaths[r.URL.Path]
		switch {
		case isWrite && r.Method != http.MethodPost:
			http.Error(w, "this endpoint expects POST", http.StatusMethodNotAllowed)
			return
		case !isWrite && r.Method != http.MethodGet && r.Method != http.MethodHead:
			http.Error(w, "this viewer is read-only", http.StatusMethodNotAllowed)
			return
		}

		// DNS rebinding defence.
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if host != "127.0.0.1" && host != "localhost" && host != "[::1]" && host != "::1" {
			http.Error(w, "unexpected Host header; this viewer only serves localhost",
				http.StatusForbidden)
			return
		}

		// Nothing here should ever be framed by another page.
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy",
			"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'")

		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	page, err := assets.ReadFile("app.html")
	if err != nil {
		http.Error(w, "viewer assets missing", http.StatusInternalServerError)
		return
	}
	writable := "false"
	if s.Runner != nil && s.ConfigPath != "" {
		writable = "true"
	}
	html := strings.ReplaceAll(string(page), "__SESSION_TOKEN__", s.writes.token)
	html = strings.ReplaceAll(html, "__WRITABLE__", writable)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(html))
}

// ---------- payloads ----------

// fixedItem is one finding that disappeared between two scans, which
// is the only direct evidence that someone acted on a report.
type fixedItem struct {
	// Kind is "fixed" or "appeared". Showing both is what makes the
	// panel honest: three resolved and two new is a different story
	// from three resolved alone.
	Kind    string `json:"kind"`
	Segment string `json:"segment"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	Check   string `json:"check"`
	ScanID  string `json:"scanId"`
	At      string `json:"at"`
	DaysAgo int    `json:"daysAgo"`
}

// rollup is the estate-wide picture the landing page opens with.
type rollup struct {
	Segments      int     `json:"segments"`
	OpenEndpoints int     `json:"openEndpoints"`
	NeedCare      int     `json:"needCare"`
	FixedTotal    int     `json:"fixedTotal"`
	PeakOpen      int     `json:"peakOpen"`
	PercentFixed  int     `json:"percentFixed"`
	OldestDays    int     `json:"oldestDays"`
	LastScan      string  `json:"lastScan,omitempty"`
	Trend         []point `json:"trend,omitempty"`
	ZoneLoad      []zone  `json:"zoneLoad,omitempty"`
}

type zone struct {
	Name string `json:"name"`
	Open int    `json:"open"`
	Care int    `json:"care"`
}

type overview struct {
	ResultsDir string          `json:"resultsDir"`
	Run        *runIndex       `json:"run,omitempty"`
	Segments   []segmentDigest `json:"segments"`
	Verdict    verdict         `json:"verdict"`
	Rollup     rollup          `json:"rollup"`
	Fixed      []fixedItem     `json:"fixed,omitempty"`
	Error      string          `json:"error,omitempty"`
}

// verdict is the single sentence the page opens with.
type verdict struct {
	Headline string `json:"headline"`
	Detail   string `json:"detail,omitempty"`
	Level    string `json:"level"` // alarm | notice | calm
}

type segmentDigest struct {
	Name              string `json:"name"`
	CIDR              string `json:"cidr"`
	Zone              string `json:"zone,omitempty"`
	Owner             string `json:"owner,omitempty"`
	ScanID            string `json:"scanId,omitempty"`
	ScannedAt         string `json:"scannedAt,omitempty"`
	DaysSincePrevious int    `json:"daysSincePrevious"`
	Baseline          bool   `json:"baseline"`
	HostsAlive        int    `json:"hostsAlive"`
	TLSEndpoints      int    `json:"tlsEndpoints"`
	NonCompliant      int    `json:"nonCompliantEndpoints"`
	New               int    `json:"new"`
	NewHighOrCritical int    `json:"newHighOrCritical"`
	Fixed             int    `json:"fixed"`
	Open              int    `json:"open"`
	OldestOpenDays    int    `json:"oldestOpenDays"`
	WorstSeverity     string `json:"worstSeverity,omitempty"`
	ScannerPosition   string `json:"scannerPosition,omitempty"`
	Legacy            int    `json:"legacyOnlyEndpoints"`
	// RiskPattern is the accepted-version set of the most concerning endpoint in the segment.
	RiskPattern []string `json:"riskPattern,omitempty"`
	RiskCount   int      `json:"riskCount"`
	History     []point  `json:"history,omitempty"`

	// Issues names what kinds of problem this network actually has, so
	// the board can show "MS17-010" rather than only a count. Ordered
	// worst first.
	Issues []issueTag `json:"issues,omitempty"`
	Error  string     `json:"error,omitempty"`
}

// issueTag is one kind of finding present on a network.
type issueTag struct {
	Label    string `json:"label"`
	Class    string `json:"class"`
	Severity string `json:"severity"`
	Count    int    `json:"count"`
}

// severityRank orders findings so a critical vulnerability always leads.
func severityRank(s string) int {
	switch s {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	}
	return 4
}

// issueTags summarises the open findings of a report into named issue
// types. MS17-010 is labelled by its bulletin number because that is
// what a patch process and auditors search for.
func issueTags(findings []finding) []issueTag {
	type acc struct {
		class, sev string
		n          int
	}
	seen := map[string]*acc{}

	for _, f := range findings {
		if f.Status == "fixed" {
			continue
		}
		label := ""
		switch f.Check {
		case "obsolete_tls_version":
			label = f.Discriminator // "TLS 1.0" / "TLS 1.1"
			if label == "" {
				label = "obsolete TLS"
			}
		case "cleartext_telnet":
			label = "TELNET"
		case "cleartext_ftp":
			label = "FTP"
		case "smbv1_enabled":
			if f.Discriminator == "MS17-010 confirmed vulnerable" {
				label = "MS17-010"
			} else {
				label = "SMBv1"
			}
		case "certificate_expiry":
			label = "cert expiry"
		case "weak_certificate_signature":
			label = "weak cert"
		default:
			continue
		}
		if _, ok := seen[label]; !ok {
			class := f.Class
			if class == "" {
				class = "tls"
			}
			seen[label] = &acc{class: class, sev: f.Severity}
		}
		seen[label].n++
		if severityRank(f.Severity) < severityRank(seen[label].sev) {
			seen[label].sev = f.Severity
		}
	}

	var out []issueTag
	for label, a := range seen {
		out = append(out, issueTag{Label: label, Class: a.class, Severity: a.sev, Count: a.n})
	}
	sort.Slice(out, func(i, j int) bool {
		if ri, rj := severityRank(out[i].Severity), severityRank(out[j].Severity); ri != rj {
			return ri < rj
		}
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Label < out[j].Label
	})
	return out
}

// point is one prior scan, for the sparkline.
type point struct {
	ScanID string `json:"scanId"`
	At     string `json:"at"`
	Open   int    `json:"open"`
	New    int    `json:"new"`
}

type runIndex struct {
	RunID           string `json:"runId"`
	StartedAt       string `json:"startedAt"`
	FinishedAt      string `json:"finishedAt"`
	DurationSeconds int    `json:"durationSeconds"`
	Totals          struct {
		ScopesScanned         int      `json:"scopesScanned"`
		ScopesFailed          int      `json:"scopesFailed"`
		HostsAlive            int      `json:"hostsAlive"`
		TLSEndpoints          int      `json:"tlsEndpoints"`
		NonCompliant          int      `json:"nonCompliantEndpoints"`
		New                   int      `json:"new"`
		NewHighOrCritical     int      `json:"newHighOrCritical"`
		Fixed                 int      `json:"fixed"`
		Persisting            int      `json:"persisting"`
		OldestOpenDays        int      `json:"oldestOpenDays"`
		ZonesNeedingAttention []string `json:"zonesNeedingAttention"`
	} `json:"totals"`
	Scopes []struct {
		Name string `json:"name"`
	} `json:"scopes"`
}

// scanReport mirrors the fields of a written report that the viewer reads.
type scanReport struct {
	ScanID     string `json:"scanId"`
	Zone       string `json:"zone"`
	Owner      string `json:"owner"`
	VLAN       string `json:"vlan"`
	StartedAt  string `json:"startedAt"`
	FinishedAt string `json:"finishedAt"`
	Scope      struct {
		Name  string `json:"name"`
		CIDR  string `json:"cidr"`
		Ports []int  `json:"ports"`
	} `json:"scope"`
	Summary struct {
		HostsAlive     int `json:"hostsAlive"`
		TargetsScanned int `json:"targetsScanned"`
		TLSEndpoints   int `json:"tlsEndpoints"`
		NonCompliant   int `json:"nonCompliantEndpoints"`
	} `json:"summary"`
	Scanner struct {
		Hostname  string   `json:"hostname"`
		Addresses []string `json:"addresses"`
		Position  string   `json:"position"`
		Note      string   `json:"note"`
	} `json:"scanner"`
	Delta struct {
		IsBaseline        bool   `json:"isBaseline"`
		PreviousScanID    string `json:"previousScanId"`
		PreviousScanAt    string `json:"previousScanAt"`
		DaysSincePrevious int    `json:"daysSincePrevious"`
		Counts            struct {
			New               int `json:"new"`
			Fixed             int `json:"fixed"`
			Persisting        int `json:"persisting"`
			NewHighOrCritical int `json:"newHighOrCritical"`
			OldestOpenDays    int `json:"oldestOpenDays"`
		} `json:"counts"`
	} `json:"delta"`
	Findings []finding `json:"findings"`
}

type finding struct {
	Host             string   `json:"host"`
	Port             int      `json:"port"`
	Check            string   `json:"check"`
	Class            string   `json:"class,omitempty"`
	Discriminator    string   `json:"discriminator"`
	Severity         string   `json:"severity"`
	Description      string   `json:"description"`
	Evidence         string   `json:"evidence"`
	Remediation      string   `json:"remediation"`
	RemediationGroup string   `json:"remediationGroup"`
	Compliance       []string `json:"compliance"`
	Status           string   `json:"status"`
	FirstSeen        string   `json:"firstSeen"`
	DaysOpen         int      `json:"daysOpen"`
	AcceptedVersions []string `json:"acceptedVersions"`
}

// ---------- handlers ----------

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	out := overview{ResultsDir: s.ResultsDir}

	if run, err := s.latestRun(); err == nil {
		out.Run = run
	}

	names, err := s.segmentNames()
	if err != nil {
		out.Error = err.Error()
		writeJSON(w, out)
		return
	}

	for _, name := range names {
		d, err := s.digest(name)
		if err != nil {
			out.Segments = append(out.Segments, segmentDigest{Name: name, Error: err.Error()})
			continue
		}
		out.Segments = append(out.Segments, d)
	}

	// Segments needing action first.
	sort.SliceStable(out.Segments, func(i, j int) bool {
		a, b := out.Segments[i], out.Segments[j]
		if a.NewHighOrCritical != b.NewHighOrCritical {
			return a.NewHighOrCritical > b.NewHighOrCritical
		}
		if a.New != b.New {
			return a.New > b.New
		}
		if a.NonCompliant != b.NonCompliant {
			return a.NonCompliant > b.NonCompliant
		}
		return a.Name < b.Name
	})

	out.Verdict = buildVerdict(out.Segments, out.Run)
	out.Rollup = s.buildRollup(out.Segments)
	out.Fixed = s.recentChanges(names, 90)
	writeJSON(w, out)
}

func (s *Server) handleSegment(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if name == "" {
		http.Error(w, "missing segment name", http.StatusBadRequest)
		return
	}
	rep, err := s.latestScan(name)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	writeJSON(w, rep)
}

// handleSegmentCSV serves a segment's current.csv worklist as a download.
func (s *Server) handleSegmentCSV(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	dir, err := s.safeSegmentPath(name)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	path := filepath.Join(dir, "current.csv")
	data, err := os.ReadFile(path)
	if err != nil {
		http.Error(w, "no CSV for this segment yet — run a scan first", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+name+"-current.csv\"")
	w.Write(data)
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(v)
}

// ---------- reading the results directory ----------

// safeSegmentPath resolves a segment directory and confirms it stays inside the results directory.
func (s *Server) safeSegmentPath(name string) (string, error) {
	if name == "" || strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return "", fmt.Errorf("invalid segment name")
	}
	root, err := filepath.Abs(s.ResultsDir)
	if err != nil {
		return "", err
	}
	full := filepath.Join(root, name)
	if !strings.HasPrefix(full, root+string(os.PathSeparator)) {
		return "", fmt.Errorf("invalid segment name")
	}
	return full, nil
}

func (s *Server) segmentNames() ([]string, error) {
	entries, err := os.ReadDir(s.ResultsDir)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", s.ResultsDir, err)
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names, nil
}

func (s *Server) scanFiles(name string) ([]string, error) {
	dir, err := s.safeSegmentPath(name)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || !strings.HasPrefix(n, "SCAN-") || !strings.HasSuffix(n, ".json") {
			continue
		}
		out = append(out, filepath.Join(dir, n))
	}
	// Scan IDs are timestamps, so lexical order is chronological.
	sort.Strings(out)
	return out, nil
}

func readReport(path string) (*scanReport, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rep scanReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return &rep, nil
}

func (s *Server) latestScan(name string) (*scanReport, error) {
	files, err := s.scanFiles(name)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no scans recorded for %q", name)
	}
	return readReport(files[len(files)-1])
}

func (s *Server) latestRun() (*runIndex, error) {
	entries, err := os.ReadDir(s.ResultsDir)
	if err != nil {
		return nil, err
	}
	var runs []string
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || !strings.HasPrefix(n, "RUN-") || !strings.HasSuffix(n, ".json") {
			continue
		}
		runs = append(runs, n)
	}
	if len(runs) == 0 {
		return nil, fmt.Errorf("no run index found")
	}
	sort.Strings(runs)

	data, err := os.ReadFile(filepath.Join(s.ResultsDir, runs[len(runs)-1]))
	if err != nil {
		return nil, err
	}
	var idx runIndex
	if err := json.Unmarshal(data, &idx); err != nil {
		return nil, err
	}
	return &idx, nil
}

// digest summarises one segment's latest scan plus its recent history.
func (s *Server) digest(name string) (segmentDigest, error) {
	files, err := s.scanFiles(name)
	if err != nil {
		return segmentDigest{}, err
	}
	if len(files) == 0 {
		return segmentDigest{}, fmt.Errorf("no scans recorded")
	}

	rep, err := readReport(files[len(files)-1])
	if err != nil {
		return segmentDigest{}, err
	}

	d := segmentDigest{
		Name:              name,
		CIDR:              rep.Scope.CIDR,
		Zone:              rep.Zone,
		Owner:             rep.Owner,
		ScanID:            rep.ScanID,
		ScannedAt:         rep.FinishedAt,
		DaysSincePrevious: rep.Delta.DaysSincePrevious,
		Baseline:          rep.Delta.IsBaseline,
		HostsAlive:        rep.Summary.HostsAlive,
		TLSEndpoints:      rep.Summary.TLSEndpoints,
		NonCompliant:      rep.Summary.NonCompliant,
		New:               rep.Delta.Counts.New,
		NewHighOrCritical: rep.Delta.Counts.NewHighOrCritical,
		Fixed:             rep.Delta.Counts.Fixed,
		Open:              rep.Delta.Counts.New + rep.Delta.Counts.Persisting,
		OldestOpenDays:    rep.Delta.Counts.OldestOpenDays,
		ScannerPosition:   rep.Scanner.Position,
	}
	d.WorstSeverity = worstOf(rep.Findings)
	d.Legacy = legacyOnlyEndpoints(rep.Findings)
	d.RiskPattern, d.RiskCount = dominantRisk(rep.Findings)
	d.Issues = issueTags(rep.Findings)

	// Recent history.
	start := 0
	if len(files) > 20 {
		start = len(files) - 20
	}
	for _, f := range files[start:] {
		r, err := readReport(f)
		if err != nil {
			continue
		}
		// Count distinct endpoints, not findings: one host accepting
		// both TLS 1.0 and 1.1 produces two findings but is a single
		// service. Counting findings here while the page counts
		// endpoints invents progress that never happened.
		d.History = append(d.History, point{
			ScanID: r.ScanID,
			At:     r.FinishedAt,
			Open:   openEndpointCount(r.Findings),
			New:    r.Delta.Counts.New,
		})
	}
	return d, nil
}

var severityOrder = []string{"critical", "high", "medium", "low", "info"}

func worstOf(fs []finding) string {
	for _, want := range severityOrder {
		for _, f := range fs {
			if f.Status == "fixed" {
				continue
			}
			if f.Severity == want {
				return want
			}
		}
	}
	return ""
}

// legacyOnlyEndpoints counts endpoints that accept an obsolete version and nothing modern.
func legacyOnlyEndpoints(fs []finding) int {
	seen := map[string]bool{}
	for _, f := range fs {
		if f.Status == "fixed" || f.RemediationGroup != "enable-modern-tls-first" {
			continue
		}
		seen[fmt.Sprintf("%s:%d", f.Host, f.Port)] = true
	}
	return len(seen)
}

// dominantRisk picks the version pattern worth showing for a whole segment.
func dominantRisk(fs []finding) ([]string, int) {
	legacyOnly := map[string][]string{}
	mixed := map[string][]string{}

	for _, f := range fs {
		if f.Status == "fixed" || f.Check != "obsolete_tls_version" || len(f.AcceptedVersions) == 0 {
			continue
		}
		ep := fmt.Sprintf("%s:%d", f.Host, f.Port)
		if f.RemediationGroup == "enable-modern-tls-first" {
			legacyOnly[ep] = f.AcceptedVersions
		} else {
			mixed[ep] = f.AcceptedVersions
		}
	}

	if len(legacyOnly) > 0 {
		return anyPattern(legacyOnly), len(legacyOnly)
	}
	if len(mixed) > 0 {
		return anyPattern(mixed), len(mixed)
	}
	return nil, 0
}

// anyPattern returns a representative pattern deterministically, so the same data always renders the same way.
func anyPattern(m map[string][]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return m[keys[0]]
}

// buildVerdict states the situation in one sentence.
func buildVerdict(segs []segmentDigest, run *runIndex) verdict {
	var failed, newHigh, newAny, open, oldest, legacy, baselines int
	zones := map[string]bool{}
	stale := 0

	for _, s := range segs {
		if s.Error != "" {
			failed++
			continue
		}
		newHigh += s.NewHighOrCritical
		newAny += s.New
		open += s.Open
		legacy += s.Legacy
		if s.Baseline {
			baselines++
		}
		if s.OldestOpenDays > oldest {
			oldest = s.OldestOpenDays
		}
		if s.DaysSincePrevious > stale {
			stale = s.DaysSincePrevious
		}
		if s.NewHighOrCritical > 0 && s.Zone != "" {
			zones[s.Zone] = true
		}
	}

	zoneList := make([]string, 0, len(zones))
	for z := range zones {
		zoneList = append(zoneList, z)
	}
	sort.Strings(zoneList)

	since := ""
	if stale > 0 {
		since = fmt.Sprintf(", since the previous scan %s ago", plural(stale, "day"))
	}

	switch {
	case len(segs) == 0:
		return verdict{
			Headline: "No scans recorded yet",
			Detail:   "Run a scan, then reload this page.",
			Level:    "calm",
		}

	case failed > 0 && failed == len(segs):
		return verdict{
			Headline: fmt.Sprintf("Could not read any of %s", plural(len(segs), "segment")),
			Detail:   "The results directory may be empty or unreadable.",
			Level:    "alarm",
		}

	case newHigh > 0:
		head := fmt.Sprintf("%s new in the last scan", plural(newHigh, "high or critical finding"))
		if len(zoneList) > 0 {
			head = fmt.Sprintf("%s new in %s", plural(newHigh, "high or critical finding"),
				zonePhrase(zoneList))
		}
		detail := strings.TrimPrefix(since, ", ")
		if detail != "" {
			detail = strings.ToUpper(detail[:1]) + detail[1:] + "."
		}
		if legacy > 0 {
			detail += fmt.Sprintf(" %s accept only an obsolete version and would go offline if it were simply disabled.",
				plural(legacy, "endpoint"))
		}
		return verdict{Headline: head, Detail: strings.TrimSpace(detail), Level: "alarm"}

	case baselines == len(segs):
		return verdict{
			Headline: fmt.Sprintf("First scan of %s recorded", plural(len(segs), "segment")),
			Detail:   "These findings are the starting inventory, not a change. The next scan will show what moved.",
			Level:    "notice",
		}

	case newAny > 0:
		return verdict{
			Headline: fmt.Sprintf("%s, none high or critical", plural(newAny, "new finding")),
			Detail:   strings.TrimSpace(strings.TrimPrefix(since, ", ")) + ".",
			Level:    "notice",
		}

	case open > 0:
		head := fmt.Sprintf("Nothing new%s", since)
		detail := fmt.Sprintf("%s still open across %s.",
			plural(open, "finding"), plural(len(segs), "segment"))
		if oldest > 0 {
			detail += fmt.Sprintf(" The oldest has been outstanding for %s.", plural(oldest, "day"))
		}
		return verdict{Headline: head, Detail: detail, Level: "notice"}

	default:
		return verdict{
			Headline: fmt.Sprintf("No obsolete TLS across %s", plural(len(segs), "segment")),
			Detail:   "Every endpoint tested negotiates TLS 1.2 or better.",
			Level:    "calm",
		}
	}
}

func zonePhrase(zones []string) string {
	switch len(zones) {
	case 1:
		return "the " + zones[0] + " zone"
	case 2:
		return "the " + zones[0] + " and " + zones[1] + " zones"
	default:
		return "the " + strings.Join(zones[:len(zones)-1], ", ") + " and " + zones[len(zones)-1] + " zones"
	}
}

func plural(n int, word string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", word)
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// buildRollup aggregates every segment into one estate-wide picture.
// Percent fixed is measured against the worst the estate has been, so
// it answers "how far have we come" rather than only "how much is
// left" — the question someone unfamiliar with the detail asks first.
func (s *Server) buildRollup(segs []segmentDigest) rollup {
	r := rollup{Segments: len(segs)}
	zones := map[string]*zone{}
	maxLen := 0

	for _, sg := range segs {
		if sg.Error != "" {
			continue
		}
		r.OpenEndpoints += sg.NonCompliant
		r.NeedCare += sg.Legacy
		if sg.OldestOpenDays > r.OldestDays {
			r.OldestDays = sg.OldestOpenDays
		}
		if sg.ScannedAt > r.LastScan {
			r.LastScan = sg.ScannedAt
		}
		if len(sg.History) > maxLen {
			maxLen = len(sg.History)
		}
		zn := sg.Zone
		if zn == "" {
			zn = "unzoned"
		}
		if _, ok := zones[zn]; !ok {
			zones[zn] = &zone{Name: zn}
		}
		zones[zn].Open += sg.NonCompliant
		zones[zn].Care += sg.Legacy
	}

	// Sum the per-segment histories into one estate trend, aligning on
	// the most recent scans so segments with different scan counts
	// still line up at the right-hand edge.
	if maxLen > 1 {
		trend := make([]point, maxLen)
		for _, sg := range segs {
			off := maxLen - len(sg.History)
			for i, p := range sg.History {
				trend[off+i].Open += p.Open
				trend[off+i].New += p.New
				if trend[off+i].At == "" {
					trend[off+i].At = p.At
				}
			}
		}
		r.Trend = trend
		for _, p := range trend {
			if p.Open > r.PeakOpen {
				r.PeakOpen = p.Open
			}
		}
	}
	if r.OpenEndpoints > r.PeakOpen {
		r.PeakOpen = r.OpenEndpoints
	}
	r.FixedTotal = r.PeakOpen - r.OpenEndpoints
	if r.FixedTotal < 0 {
		r.FixedTotal = 0
	}
	if r.PeakOpen > 0 {
		r.PercentFixed = int(float64(r.FixedTotal) / float64(r.PeakOpen) * 100)
	} else {
		r.PercentFixed = 100
	}

	for _, z := range zones {
		r.ZoneLoad = append(r.ZoneLoad, *z)
	}
	sort.Slice(r.ZoneLoad, func(i, j int) bool {
		if r.ZoneLoad[i].Open != r.ZoneLoad[j].Open {
			return r.ZoneLoad[i].Open > r.ZoneLoad[j].Open
		}
		return r.ZoneLoad[i].Name < r.ZoneLoad[j].Name
	})
	return r
}

// recentChanges walks recent scans of every segment and collects the
// findings marked fixed, newest first. The client filters by age; the
// server returns a generous window so switching the filter needs no
// round trip.
func (s *Server) recentChanges(names []string, withinDays int) []fixedItem {
	var out []fixedItem
	cutoff := time.Now().AddDate(0, 0, -withinDays)

	for _, name := range names {
		files, err := s.scanFiles(name)
		if err != nil {
			continue
		}
		start := 0
		if len(files) > 40 {
			start = len(files) - 40
		}
		for _, f := range files[start:] {
			rep, err := readReport(f)
			if err != nil {
				continue
			}
			at, err := time.Parse(time.RFC3339, rep.FinishedAt)
			if err != nil || at.Before(cutoff) {
				continue
			}
			for _, fd := range rep.Findings {
				kind := ""
				switch fd.Status {
				case "fixed":
					kind = "fixed"
				case "new":
					// A baseline scan marks everything new; that is an
					// inventory, not a change, so it is not movement.
					if rep.Delta.IsBaseline {
						continue
					}
					kind = "appeared"
				default:
					continue
				}
				out = append(out, fixedItem{
					Kind: kind, Segment: name, Host: fd.Host, Port: fd.Port,
					Check: fd.Check, ScanID: rep.ScanID,
					At:      rep.FinishedAt,
					DaysAgo: int(time.Since(at).Hours() / 24),
				})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At > out[j].At })
	if len(out) > 200 {
		out = out[:200]
	}
	return out
}

// openEndpointCount counts distinct host:port pairs with an unresolved
// finding.
func openEndpointCount(fs []finding) int {
	seen := map[string]bool{}
	for _, f := range fs {
		if f.Status == "fixed" {
			continue
		}
		seen[f.Host+":"+strconv.Itoa(f.Port)] = true
	}
	return len(seen)
}
