// scanner is the CLI entrypoint for discovery, scanning, and local results viewing.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"tlsvlanscanner/internal/config"
	"tlsvlanscanner/internal/delta"
	"tlsvlanscanner/internal/discovery"
	"tlsvlanscanner/internal/plugin"
	"tlsvlanscanner/internal/plugin/plaintext"
	"tlsvlanscanner/internal/plugin/smb"
	"tlsvlanscanner/internal/plugin/tlsscan"
	reportpkg "tlsvlanscanner/internal/report"
	"tlsvlanscanner/internal/scope"
	"tlsvlanscanner/internal/vantage"
	"tlsvlanscanner/internal/webui"
)

// Exit codes let any external system.
const (
	exitClean    = 0 // scan succeeded, nothing new
	exitNewFinds = 1 // scan succeeded, new high or critical findings
	exitFailed   = 2 // the scan itself did not complete
)

// scanReport is the JSON payload written for one scan run.
type scanReport struct {
	ScanID string `json:"scanId"`
	// Scope records exactly what this scan covered.
	Scope scope.Scope `json:"scope"`
	// Zone and Owner carry the segment's business context into the report.
	Zone  string `json:"zone,omitempty"`
	Owner string `json:"owner,omitempty"`
	// VLAN duplicates Scope.CIDR for readers written before Scope existed.
	VLAN             string             `json:"vlan"`
	StartedAt        string             `json:"startedAt"`
	FinishedAt       string             `json:"finishedAt"`
	DurationSeconds  int                `json:"durationSeconds"`
	Summary          summary            `json:"summary"`
	Scanner          vantage.Info       `json:"scanner"`
	Delta            delta.Result       `json:"delta"`
	ExceptionsActive int                `json:"exceptionsActive"`
	Findings         []plugin.Finding   `json:"findings"`
	Exceptions       []config.Exception `json:"exceptions"`
}

// summary tracks the top-level counts for a scan.
type summary struct {
	HostsAlive         int            `json:"hostsAlive"`
	TargetsScanned     int            `json:"targetsScanned"`
	TLSEndpoints       int            `json:"tlsEndpoints"`
	NonCompliantEndpts int            `json:"nonCompliantEndpoints"`
	FindingsBySeverity map[string]int `json:"findingsBySeverity"`
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(exitFailed)
	}

	cmd := os.Args[1]

	// probe is a standalone check for one host: it runs the SMB / MS17-010
	// detection and prints the verdict, so the logic can be validated
	// against a known target without a full config or scan.
	if cmd == "probe" {
		runProbe(os.Args[2:])
		return
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	configPath := fs.String("config", "configs/scanner.json", "path to scanner config file")
	verbose := fs.Bool("v", false, "print live progress while scanning")
	scopeNames := fs.String("scope", "", "comma-separated scope names to run (default: all enabled)")
	tags := fs.String("tag", "", "comma-separated tags; runs scopes carrying any of them")
	zones := fs.String("zone", "", "comma-separated zones; runs scopes in any of them")
	all := fs.Bool("all", false, "include scopes marked disabled")
	port := fs.Int("port", 8087, "port for the local viewer (serve only)")
	fs.Parse(os.Args[2:])

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load config: %v\n", err)
		os.Exit(exitFailed)
	}

	filter := config.Filter{
		Names:           splitList(*scopeNames),
		Tags:            splitList(*tags),
		Zones:           splitList(*zones),
		IncludeDisabled: *all,
	}

	// serve only reads what previous scans wrote.
	if cmd == "serve" {
		srv := &webui.Server{
			ResultsDir: cfg.ResultsDirOrDefault(),
			Port:       *port,
			ConfigPath: *configPath,
			Runner:     scanRunner{verbose: *verbose},
		}
		if err := srv.ListenAndServe(); err != nil {
			fmt.Fprintf(os.Stderr, "viewer failed: %v\n", err)
			os.Exit(exitFailed)
		}
		return
	}

	scopes, err := cfg.Resolve(filter)
	if err != nil {
		fmt.Fprintf(os.Stderr, "configuration error: %v\n", err)
		os.Exit(exitFailed)
	}

	switch cmd {
	case "scan":
		runScan(cfg, scopes, *verbose)
	case "discover":
		runDiscover(cfg, scopes, *verbose)
	case "list":
		runList(cfg, scopes)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", cmd)
		usage()
		os.Exit(exitFailed)
	}
}

func runProbe(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: scanner probe <host> [port]")
		os.Exit(exitFailed)
	}
	host := args[0]
	port := 445
	if len(args) > 1 {
		if v, err := strconv.Atoi(args[1]); err == nil {
			port = v
		}
	}
	p := smb.New()
	findings, _ := p.Scan(plugin.Target{Host: host, Port: port})
	if len(findings) == 0 {
		fmt.Printf("%s:%d  no SMBv1 finding (SMBv1 not enabled, or host unreachable)\n", host, port)
		return
	}
	f := findings[0]
	fmt.Printf("host       : %s:%d\n", host, port)
	fmt.Printf("severity   : %s\n", f.Severity)
	fmt.Printf("description: %s\n", f.Description)
	fmt.Printf("evidence   : %s\n", f.Evidence)
	fmt.Printf("remediation: %s\n", f.Remediation)
}

func usage() {
	fmt.Fprint(os.Stderr, `usage: scanner <command> [flags]

commands:
  list       show which segments would be scanned, and with what settings
  discover   list reachable services only; no TLS handshakes
  scan       full scan, writes a report per segment
  serve      browse past results in a local, read-only web viewer

flags:
  -config <path>   configuration file (default configs/scanner.json)
  -scope a,b       run only these segments, by name
  -tag a,b         run segments carrying any of these tags
  -zone a,b        run segments in any of these zones
  -all             include segments marked "enabled": false
  -v               print live progress

examples:
  scanner list -config example.json
  scanner serve -config example.json
  scanner scan -config example.json -zone cde
  scanner scan -config example.json -tag pci -v
`)
}

func splitList(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func runList(cfg *config.Config, scopes []config.Resolved) {
	fmt.Printf("%d segment(s) would be scanned from %s\n\n", len(scopes), cfg.ResultsDirOrDefault())
	fmt.Printf("  %-20s %-10s %-18s %6s %5s %5s  %s\n",
		"SCOPE", "ZONE", "RANGE", "PORTS", "CONC", "T/O", "OWNER")
	fmt.Printf("  %s\n", strings.Repeat("-", 88))
	for _, sc := range scopes {
		owner := sc.Owner
		if owner == "" {
			owner = "-"
		}
		zone := sc.Zone
		if zone == "" {
			zone = "-"
		}
		fmt.Printf("  %-20s %-10s %-18s %6d %5d %4ds  %s\n",
			truncate(sc.Scope.Name, 20), truncate(zone, 10), sc.Scope.CIDR,
			len(sc.Scope.Ports), sc.Concurrency, int(sc.Timeout.Seconds()), owner)
	}
	fmt.Println()
	for _, sc := range scopes {
		fmt.Printf("  %-20s ports %v\n", truncate(sc.Scope.Name, 20), sc.Scope.Ports)
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n <= 1 {
		return s[:n]
	}
	return s[:n-1] + "\u2026"
}

func progressWriter(verbose bool) io.Writer {
	if verbose {
		return os.Stderr
	}
	return nil
}

// pluginPorts returns the ports the enabled protocol plugins need
// added to discovery, so their checks have targets to run against.
func pluginPorts(cfg *config.Config) []int {
	var extra []int
	if cfg.PlaintextEnabled() {
		extra = append(extra, plaintext.New().Ports()...)
	}
	if cfg.SMBEnabled() {
		extra = append(extra, smb.New().Ports()...)
	}
	return extra
}

// withPluginPorts merges configured ports with the ports the enabled
// protocol plugins need, de-duplicated and order-stable. Applied to
// both the probe list and the scan list so enabling a check is the
// only thing an operator has to do.
func withPluginPorts(base, extra []int) []int {
	seen := map[int]bool{}
	var out []int
	for _, p := range base {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, p := range extra {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func discoveryConfig(sc config.Resolved, extraPorts []int, progress io.Writer) discovery.Config {
	return discovery.Config{
		CIDR:  sc.Scope.CIDR,
		Ports: withPluginPorts(sc.Scope.Ports, extraPorts),
		// The extra ports go into the probe list too. A device whose
		// only open port is telnet answers nothing on 22/443/8443, so
		// without this it would be marked dead and never scanned —
		// enabling the check would silently do nothing.
		ProbePorts:           withPluginPorts(sc.ProbePorts, extraPorts),
		Concurrency:          sc.Concurrency,
		DiscoveryConcurrency: sc.DiscoveryConcurrency,
		Timeout:              sc.Timeout,
		DiscoveryTimeout:     sc.DiscoveryTimeout,
		Progress:             progress,
	}
}

func runDiscover(cfg *config.Config, scopes []config.Resolved, verbose bool) {
	enc := json.NewEncoder(os.Stdout)
	for i, sc := range scopes {
		if len(scopes) > 1 {
			fmt.Fprintf(os.Stderr, "\n[%d/%d] %s\n", i+1, len(scopes), sc.Scope.Describe())
		}
		targets, err := discovery.Sweep(context.Background(), discoveryConfig(sc, pluginPorts(cfg), progressWriter(verbose)))
		if err != nil {
			fmt.Fprintf(os.Stderr, "discovery failed for %s: %v\n", sc.Scope.Name, err)
			os.Exit(exitFailed)
		}
		fmt.Fprintf(os.Stderr, "discovery complete for %s: %d live target(s) found\n",
			sc.Scope.Name, len(targets))
		for _, t := range targets {
			enc.Encode(t)
		}
	}
}

// runIndex is the consolidated record for one multi-scope run.
type runIndex struct {
	RunID           string        `json:"runId"`
	StartedAt       string        `json:"startedAt"`
	FinishedAt      string        `json:"finishedAt"`
	DurationSeconds int           `json:"durationSeconds"`
	Totals          runTotals     `json:"totals"`
	Scopes          []scopeResult `json:"scopes"`
}

type runTotals struct {
	ScopesScanned     int `json:"scopesScanned"`
	ScopesFailed      int `json:"scopesFailed"`
	HostsAlive        int `json:"hostsAlive"`
	TLSEndpoints      int `json:"tlsEndpoints"`
	NonCompliant      int `json:"nonCompliantEndpoints"`
	New               int `json:"new"`
	NewHighOrCritical int `json:"newHighOrCritical"`
	Fixed             int `json:"fixed"`
	Persisting        int `json:"persisting"`
	OldestOpenDays    int `json:"oldestOpenDays"`
	// ZonesNeedingAttention names the compliance zones carrying new high or critical findings.
	ZonesNeedingAttention []string `json:"zonesNeedingAttention,omitempty"`
}

type scopeResult struct {
	Name              string `json:"name"`
	CIDR              string `json:"cidr"`
	Zone              string `json:"zone,omitempty"`
	Owner             string `json:"owner,omitempty"`
	ScanID            string `json:"scanId,omitempty"`
	Baseline          bool   `json:"baseline"`
	HostsAlive        int    `json:"hostsAlive"`
	TLSEndpoints      int    `json:"tlsEndpoints"`
	NonCompliant      int    `json:"nonCompliantEndpoints"`
	New               int    `json:"new"`
	NewHighOrCritical int    `json:"newHighOrCritical"`
	Fixed             int    `json:"fixed"`
	Persisting        int    `json:"persisting"`
	OldestOpenDays    int    `json:"oldestOpenDays"`
	WorstSeverity     string `json:"worstSeverity,omitempty"`
	ScannerPosition   string `json:"scannerPosition,omitempty"`
	ReportPath        string `json:"reportPath,omitempty"`
	Error             string `json:"error,omitempty"`
}

// runScan executes each selected scope and writes a consolidated index.
func runScan(cfg *config.Config, scopes []config.Resolved, verbose bool) {
	startedAt := time.Now().UTC()
	runID := "RUN-" + startedAt.Format("2006-01-02-150405")
	multi := len(scopes) > 1

	idx := runIndex{RunID: runID, StartedAt: startedAt.Format(time.RFC3339)}
	zones := map[string]bool{}

	for i, sc := range scopes {
		if multi {
			fmt.Printf("\n[%d/%d] %s\n", i+1, len(scopes), sc.Scope.Describe())
		}
		res := scanScope(cfg, sc, verbose, !multi)
		idx.Scopes = append(idx.Scopes, res)

		if res.Error != "" {
			idx.Totals.ScopesFailed++
			continue
		}
		idx.Totals.ScopesScanned++
		idx.Totals.HostsAlive += res.HostsAlive
		idx.Totals.TLSEndpoints += res.TLSEndpoints
		idx.Totals.NonCompliant += res.NonCompliant
		idx.Totals.New += res.New
		idx.Totals.NewHighOrCritical += res.NewHighOrCritical
		idx.Totals.Fixed += res.Fixed
		idx.Totals.Persisting += res.Persisting
		if res.OldestOpenDays > idx.Totals.OldestOpenDays {
			idx.Totals.OldestOpenDays = res.OldestOpenDays
		}
		if res.NewHighOrCritical > 0 && res.Zone != "" {
			zones[res.Zone] = true
		}
	}

	for z := range zones {
		idx.Totals.ZonesNeedingAttention = append(idx.Totals.ZonesNeedingAttention, z)
	}
	sort.Strings(idx.Totals.ZonesNeedingAttention)

	finishedAt := time.Now().UTC()
	idx.FinishedAt = finishedAt.Format(time.RFC3339)
	idx.DurationSeconds = int(finishedAt.Sub(startedAt).Seconds())

	indexPath := filepath.Join(cfg.ResultsDirOrDefault(), runID+".json")
	if err := writeRunIndex(cfg.ResultsDirOrDefault(), runID, idx); err != nil {
		fmt.Fprintf(os.Stderr, "warning: failed to write run index: %v\n", err)
		indexPath = ""
	}

	if multi {
		printRunSummary(idx, indexPath)
	}

	switch {
	case idx.Totals.ScopesFailed > 0:
		os.Exit(exitFailed)
	case idx.Totals.NewHighOrCritical > 0:
		os.Exit(exitNewFinds)
	}
}

func scanScopeStreaming(ctx context.Context, cfg *config.Config, sc config.Resolved, w io.Writer) scopeResult {
	return scanScopeCore(ctx, cfg, sc, w, false)
}

func scanScope(cfg *config.Config, sc config.Resolved, verbose, detail bool) scopeResult {
	var progress io.Writer
	if verbose {
		progress = os.Stderr
	}
	// The CLI has no stop button: Ctrl+C ends the process outright.
	return scanScopeCore(context.Background(), cfg, sc, progress, detail)
}

// scanScopeCore is the shared implementation for single-scope scans.
func scanScopeCore(ctx context.Context, cfg *config.Config, sc config.Resolved, progress io.Writer, detail bool) scopeResult {
	res := scopeResult{
		Name:  sc.Scope.Name,
		CIDR:  sc.Scope.CIDR,
		Zone:  sc.Zone,
		Owner: sc.Owner,
	}

	startedAt := time.Now().UTC()
	// Second precision.
	scanID := "SCAN-" + startedAt.Format("2006-01-02-150405")
	resultsDir := filepath.Join(cfg.ResultsDirOrDefault(), sc.Scope.Name)

	targets, err := discovery.Sweep(ctx, discoveryConfig(sc, pluginPorts(cfg), progress))
	if err != nil {
		if ctx.Err() != nil {
			// Stopped on purpose: report nothing and write nothing, so
			// the previous scan stays the current picture.
			res.Error = "scan stopped"
			if progress != nil {
				fmt.Fprintf(progress, "  stopped during discovery of %s; nothing saved\n", sc.Scope.Name)
			}
			return res
		}
		res.Error = err.Error()
		if progress != nil {
			fmt.Fprintf(progress, "  discovery failed for %s: %v\n", sc.Scope.Name, err)
		}
		return res
	}

	// Register every security check here.
	tlsPlugin := tlsscan.New()
	tlsPlugin.DialTimeout = sc.Timeout
	tlsPlugin.ReportCompliant = cfg.ReportCompliantEndpoints
	tlsPlugin.CheckCertExpiry = cfg.CheckCertExpiry

	plugins := []plugin.Plugin{tlsPlugin}
	if cfg.PlaintextEnabled() {
		plugins = append(plugins, plaintext.New())
	}
	if cfg.SMBEnabled() {
		plugins = append(plugins, smb.New())
	}
	exceptions := cfg.ExceptionSet()

	if progress != nil {
		fmt.Fprintf(progress, "  scanning %d target(s)\n", len(targets))
	}

	var findings []plugin.Finding
	for _, t := range targets {
		// Checked per target: a single segment can take minutes, and a
		// stop that only lands between segments would never fire.
		select {
		case <-ctx.Done():
			res.Error = "scan stopped"
			if progress != nil {
				fmt.Fprintf(progress, "  stopped before finishing %s\n", sc.Scope.Name)
			}
			return res
		default:
		}
		if exceptions.Contains(t.Host, t.Port) {
			if progress != nil {
				fmt.Fprintf(progress, "  skip %s:%d (documented exception)\n", t.Host, t.Port)
			}
			continue
		}
		for _, p := range plugins {
			if !plugin.AppliesTo(p, t.Port) {
				continue
			}
			fs, err := p.Scan(t)
			if err != nil {
				if progress != nil {
					fmt.Fprintf(progress, "  plugin %s failed on %s:%d: %v\n", p.Name(), t.Host, t.Port, err)
				}
				continue
			}
			if progress != nil && len(fs) > 0 {
				fmt.Fprintf(progress, "  %s:%d -> %d finding(s)\n", t.Host, t.Port, len(fs))
			}
			findings = append(findings, fs...)
		}
	}

	finishedAt := time.Now().UTC()

	// Compare against the previous run of THIS segment.
	baseline := loadPreviousScan(resultsDir, scanID, sc.Scope)
	d := delta.Compare(findings, baseline, finishedAt)
	findings = d.Merge()

	report := scanReport{
		ScanID:           scanID,
		Scope:            sc.Scope,
		Zone:             sc.Zone,
		Owner:            sc.Owner,
		VLAN:             sc.Scope.CIDR,
		StartedAt:        startedAt.Format(time.RFC3339),
		FinishedAt:       finishedAt.Format(time.RFC3339),
		DurationSeconds:  int(finishedAt.Sub(startedAt).Seconds()),
		Summary:          buildSummary(targets, findings),
		Scanner:          vantage.Detect(sc.Scope.CIDR),
		Delta:            d,
		ExceptionsActive: len(cfg.Exceptions),
		Findings:         findings,
		Exceptions:       cfg.Exceptions,
	}

	if err := writeReport(resultsDir, scanID, report); err != nil {
		res.Error = err.Error()
		if progress != nil {
			fmt.Fprintf(progress, "  failed to write results for %s: %v\n", sc.Scope.Name, err)
		}
		return res
	}

	// The HTML dashboard is optional.
	dashPath := ""
	if cfg.HTMLDashboard {
		dashPath = filepath.Join(resultsDir, scanID+".html")
		if err := renderDashboard(dashPath, cfg, report); err != nil {
			fmt.Fprintf(os.Stderr, "warning: failed to render dashboard: %v\n", err)
			dashPath = ""
		}
	}

	jsonPath := filepath.Join(resultsDir, scanID+".json")

	// Write the CSV export next to the JSON.
	if err := reportpkg.WriteCSV(reportpkg.CSVInput{
		Segment:    sc.Scope.Name,
		ScanID:     scanID,
		ScannedAt:  finishedAt.Format(time.RFC3339),
		Findings:   findings,
		ResultsDir: resultsDir,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "warning: failed to write CSV for %s: %v\n", sc.Scope.Name, err)
	}

	if detail {
		printConsoleSummary(report, jsonPath, dashPath)
	} else {
		printScopeLine(report)
	}

	res.ScanID = scanID
	res.Baseline = d.IsBaseline
	res.HostsAlive = report.Summary.HostsAlive
	res.TLSEndpoints = report.Summary.TLSEndpoints
	res.NonCompliant = report.Summary.NonCompliantEndpts
	res.New = d.Counts.New
	res.NewHighOrCritical = d.Counts.NewHighOrCritical
	res.Fixed = d.Counts.Fixed
	res.Persisting = d.Counts.Persisting
	res.OldestOpenDays = d.Counts.OldestOpenDays
	res.WorstSeverity = worstSeverity(findings)
	res.ScannerPosition = report.Scanner.Position
	res.ReportPath = jsonPath
	return res
}

func printScopeLine(r scanReport) {
	d := r.Delta
	switch {
	case d.IsBaseline:
		fmt.Printf("  baseline: %d host(s), %d finding(s) recorded\n",
			r.Summary.HostsAlive, d.Counts.New)
	case d.Counts.NewHighOrCritical > 0:
		fmt.Printf("  %d NEW high/critical  (%d new, %d fixed, %d open)\n",
			d.Counts.NewHighOrCritical, d.Counts.New, d.Counts.Fixed, d.Counts.Persisting)
	default:
		fmt.Printf("  %d new, %d fixed, %d open\n",
			d.Counts.New, d.Counts.Fixed, d.Counts.Persisting)
	}
}

func printRunSummary(idx runIndex, indexPath string) {
	rows := append([]scopeResult(nil), idx.Scopes...)
	sort.SliceStable(rows, func(i, j int) bool {
		if (rows[i].Error != "") != (rows[j].Error != "") {
			return rows[i].Error != ""
		}
		if rows[i].NewHighOrCritical != rows[j].NewHighOrCritical {
			return rows[i].NewHighOrCritical > rows[j].NewHighOrCritical
		}
		if rows[i].New != rows[j].New {
			return rows[i].New > rows[j].New
		}
		return rows[i].NonCompliant > rows[j].NonCompliant
	})

	line := strings.Repeat("=", 78)
	fmt.Printf("\n%s\n", line)
	fmt.Printf(" RUN SUMMARY  %s          %d segment(s) in %ds\n",
		idx.RunID, len(idx.Scopes), idx.DurationSeconds)
	fmt.Printf("%s\n", line)
	fmt.Printf(" %-18s %-10s %5s %6s %6s %7s  %s\n",
		"SEGMENT", "ZONE", "NEW", "FIXED", "OPEN", "WORST", "STATUS")
	fmt.Printf(" %s\n", strings.Repeat("-", 76))

	for _, r := range rows {
		zone := r.Zone
		if zone == "" {
			zone = "-"
		}
		if r.Error != "" {
			fmt.Printf(" %-18s %-10s %5s %6s %6s %7s  FAILED\n",
				truncate(r.Name, 18), truncate(zone, 10), "-", "-", "-", "-")
			continue
		}
		worst := r.WorstSeverity
		if worst == "" {
			worst = "-"
		}
		status := "clean"
		switch {
		case r.Baseline:
			status = "baseline"
		case r.NewHighOrCritical > 0:
			status = fmt.Sprintf("%d NEW HIGH/CRIT", r.NewHighOrCritical)
		case r.New > 0:
			status = "new findings"
		case r.Persisting > 0:
			status = "backlog only"
		}
		fmt.Printf(" %-18s %-10s %5d %6d %6d %7s  %s\n",
			truncate(r.Name, 18), truncate(zone, 10),
			r.New, r.Fixed, r.Persisting, strings.ToUpper(worst), status)
	}

	fmt.Printf(" %s\n", strings.Repeat("-", 76))
	t := idx.Totals
	fmt.Printf(" %d host(s), %d TLS endpoint(s), %d non-compliant\n",
		t.HostsAlive, t.TLSEndpoints, t.NonCompliant)

	switch {
	case t.ScopesFailed > 0:
		fmt.Printf(" %d segment(s) FAILED to scan - their results are not current\n", t.ScopesFailed)
	case t.NewHighOrCritical > 0:
		fmt.Printf(" %d new high/critical finding(s) require attention\n", t.NewHighOrCritical)
	case t.New > 0:
		fmt.Printf(" %d new finding(s), none high or critical\n", t.New)
	default:
		fmt.Printf(" nothing new since the previous run\n")
	}
	if len(t.ZonesNeedingAttention) > 0 {
		fmt.Printf(" zones affected: %s\n", strings.Join(t.ZonesNeedingAttention, ", "))
	}
	if t.OldestOpenDays > 0 {
		fmt.Printf(" oldest outstanding finding: %d day(s)\n", t.OldestOpenDays)
	}

	// Owners of segments with new high or critical findings.
	owners := map[string][]string{}
	for _, r := range rows {
		if r.NewHighOrCritical > 0 && r.Owner != "" {
			owners[r.Owner] = append(owners[r.Owner], r.Name)
		}
	}
	if len(owners) > 0 {
		fmt.Printf("\n ACTION REQUIRED BY\n")
		keys := make([]string, 0, len(owners))
		for o := range owners {
			keys = append(keys, o)
		}
		sort.Strings(keys)
		for _, o := range keys {
			fmt.Printf("   %-32s %s\n", o, strings.Join(owners[o], ", "))
		}
	}

	if indexPath != "" {
		fmt.Printf("\n run index: %s\n", indexPath)
	}
}

func worstSeverity(findings []plugin.Finding) string {
	order := []plugin.Severity{
		plugin.SeverityCritical, plugin.SeverityHigh,
		plugin.SeverityMedium, plugin.SeverityLow,
	}
	for _, want := range order {
		for _, f := range findings {
			if f.Status == plugin.StatusFixed {
				continue
			}
			if f.Severity == want {
				return string(want)
			}
		}
	}
	return ""
}

func writeRunIndex(dir, runID string, idx runIndex) error {
	if dir == "" {
		dir = "results"
	}
	if err := os.MkdirAll(dir, 0750); err != nil {
		return err
	}
	data, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return err
	}
	final := filepath.Join(dir, runID+".json")
	tmp := final + ".tmp"
	if err := os.WriteFile(tmp, data, 0640); err != nil {
		return err
	}
	if err := os.Rename(tmp, final); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "latest-run.json"), data, 0640)
}

func renderDashboard(path string, cfg *config.Config, r scanReport) error {
	if err := reportpkg.Render(path, reportpkg.Input{
		ScanID:          r.ScanID,
		VLAN:            r.VLAN,
		FinishedAt:      r.FinishedAt,
		DurationSeconds: r.DurationSeconds,
		Summary: reportpkg.Summary{
			HostsAlive:         r.Summary.HostsAlive,
			TargetsScanned:     r.Summary.TargetsScanned,
			TLSEndpoints:       r.Summary.TLSEndpoints,
			NonCompliantEndpts: r.Summary.NonCompliantEndpts,
		},
		Delta:      r.Delta,
		Findings:   r.Findings,
		Exceptions: cfg.Exceptions,
	}); err != nil {
		return err
	}
	// Stable pointer to the newest dashboard.
	return copyFile(path, filepath.Join(filepath.Dir(path), "latest.html"))
}

func copyFile(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, data, 0640)
}

func loadPreviousScan(dir, currentScanID string, sc scope.Scope) delta.Baseline {
	if dir == "" {
		dir = "results"
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return delta.Baseline{}
	}

	var candidates []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasPrefix(name, "SCAN-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		if strings.TrimSuffix(name, ".json") == currentScanID {
			continue
		}
		candidates = append(candidates, name)
	}
	if len(candidates) == 0 {
		return delta.Baseline{}
	}

	// Scan IDs are timestamp-ordered, so lexical sort is chronological.
	sort.Strings(candidates)
	for i := len(candidates) - 1; i >= 0; i-- {
		data, err := os.ReadFile(filepath.Join(dir, candidates[i]))
		if err != nil {
			continue
		}
		var prev scanReport
		if err := json.Unmarshal(data, &prev); err != nil {
			continue
		}
		if !sc.Matches(prev.Scope) {
			continue
		}

		// Findings already marked fixed in the previous run are resolved history.
		var live []plugin.Finding
		for _, f := range prev.Findings {
			if f.Status == plugin.StatusFixed {
				continue
			}
			live = append(live, f)
		}
		takenAt, _ := time.Parse(time.RFC3339, prev.FinishedAt)
		return delta.Baseline{ScanID: prev.ScanID, Findings: live, TakenAt: takenAt}
	}
	return delta.Baseline{}
}

func printConsoleSummary(r scanReport, path, dashPath string) {
	s := r.Summary
	d := r.Delta

	fmt.Printf("\nscan %s completed in %ds\n", r.ScanID, r.DurationSeconds)
	fmt.Printf("  %d host(s) alive, %d target(s) scanned, %d TLS endpoint(s), %d non-compliant\n",
		s.HostsAlive, s.TargetsScanned, s.TLSEndpoints, s.NonCompliantEndpts)

	if r.Scanner.Position == vantage.PositionRouted {
		fmt.Printf("\n  NOTE: scanned across a router from %v.\n",
			r.Scanner.Addresses)
		fmt.Printf("        Firewalls between here and the target may hide services;\n")
		fmt.Printf("        an absent finding is not proof of compliance.\n")
	}

	if d.IsBaseline {
		fmt.Printf("\n  BASELINE RUN — no previous scan to compare against.\n")
		fmt.Printf("  %d finding(s) recorded as the initial inventory.\n", d.Counts.New)
	} else {
		gap := ""
		if d.DaysSincePrevious > 0 {
			gap = fmt.Sprintf(" (%d day(s) ago)", d.DaysSincePrevious)
		}
		fmt.Printf("\n  CHANGES SINCE %s%s\n", d.PreviousScanID, gap)
		fmt.Printf("    new:        %d", d.Counts.New)
		if d.Counts.NewHighOrCritical > 0 {
			fmt.Printf("  (%d high/critical — review these first)", d.Counts.NewHighOrCritical)
		}
		fmt.Println()
		fmt.Printf("    fixed:      %d\n", d.Counts.Fixed)
		fmt.Printf("    persisting: %d", d.Counts.Persisting)
		if d.Counts.OldestOpenDays > 0 {
			fmt.Printf("  (oldest open %d day(s))", d.Counts.OldestOpenDays)
		}
		fmt.Println()
	}

	// With a manually operated scan the interval between runs is unpredictable.
	if d.DaysSincePrevious >= 14 {
		fmt.Printf("\n  NOTE: %d days since this segment was last scanned. A finding marked\n", d.DaysSincePrevious)
		fmt.Printf("        new appeared at some point in that window, not necessarily today.\n")
	}

	if len(d.New) > 0 && !d.IsBaseline {
		fmt.Printf("\n  NEW FINDINGS\n")
		for i, f := range d.New {
			if i == 10 {
				fmt.Printf("    ... and %d more\n", len(d.New)-10)
				break
			}
			fmt.Printf("    [%s] %s:%d — %s\n", strings.ToUpper(string(f.Severity)), f.Host, f.Port, f.Description)
		}
	}

	if groups := groupByRemediation(r.Findings); len(groups) > 0 {
		fmt.Printf("\n  WORK REQUIRED (findings grouped by corrective action)\n")
		for _, g := range groups {
			fmt.Printf("    %-28s %d finding(s) across %d endpoint(s)\n", g.Name, g.Findings, g.Endpoints)
		}
	}

	if top := topOffenders(r.Findings, 5); len(top) > 0 {
		fmt.Printf("\n  TOP HOSTS BY OPEN FINDINGS\n")
		for _, h := range top {
			fmt.Printf("    %-20s %d\n", h.Host, h.Count)
		}
	}

	fmt.Printf("\n  json report: %s\n", path)
	if dashPath != "" {
		fmt.Printf("  dashboard:   %s\n", dashPath)
	}
}

type remediationGroup struct {
	Name      string
	Findings  int
	Endpoints int
}

func groupByRemediation(findings []plugin.Finding) []remediationGroup {
	type acc struct {
		count     int
		endpoints map[string]bool
	}
	groups := map[string]*acc{}

	for _, f := range findings {
		if f.Status == plugin.StatusFixed || f.RemediationGroup == "" {
			continue
		}
		g, ok := groups[f.RemediationGroup]
		if !ok {
			g = &acc{endpoints: map[string]bool{}}
			groups[f.RemediationGroup] = g
		}
		g.count++
		g.endpoints[fmt.Sprintf("%s:%d", f.Host, f.Port)] = true
	}

	var out []remediationGroup
	for name, g := range groups {
		out = append(out, remediationGroup{Name: name, Findings: g.count, Endpoints: len(g.endpoints)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Findings > out[j].Findings })
	return out
}

type hostCount struct {
	Host  string
	Count int
}

func topOffenders(findings []plugin.Finding, n int) []hostCount {
	counts := map[string]int{}
	for _, f := range findings {
		if f.Status == plugin.StatusFixed || f.Severity == plugin.SeverityInfo {
			continue
		}
		counts[f.Host]++
	}
	var out []hostCount
	for h, c := range counts {
		out = append(out, hostCount{Host: h, Count: c})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Host < out[j].Host
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func buildSummary(targets []plugin.Target, findings []plugin.Finding) summary {
	hosts := make(map[string]bool)
	for _, t := range targets {
		hosts[t.Host] = true
	}

	bySeverity := make(map[string]int)
	tlsEndpoints := make(map[string]bool)
	nonCompliant := make(map[string]bool)

	for _, f := range findings {
		bySeverity[string(f.Severity)]++
		key := fmt.Sprintf("%s:%d", f.Host, f.Port)
		switch f.CheckName {
		case "tls_version_inventory":
			tlsEndpoints[key] = true
			if !strings.Contains(f.Description, "verified compliant") {
				nonCompliant[key] = true
			}
		case "obsolete_tls_version":
			tlsEndpoints[key] = true
			nonCompliant[key] = true
		case "certificate_expiry", "weak_certificate_signature":
			tlsEndpoints[key] = true
		}
	}

	return summary{
		HostsAlive:         len(hosts),
		TargetsScanned:     len(targets),
		TLSEndpoints:       len(tlsEndpoints),
		NonCompliantEndpts: len(nonCompliant),
		FindingsBySeverity: bySeverity,
	}
}

func writeReport(dir, scanID string, report scanReport) error {
	if dir == "" {
		dir = "results"
	}
	if err := os.MkdirAll(dir, 0750); err != nil {
		return err
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	finalPath := filepath.Join(dir, scanID+".json")
	tmpPath := finalPath + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0640); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		return err
	}
	// Also update a stable "latest.json" pointer.
	return os.WriteFile(filepath.Join(dir, "latest.json"), data, 0640)
}
