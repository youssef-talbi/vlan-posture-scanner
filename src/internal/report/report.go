// Package report renders a scan into a self-contained HTML dashboard.
package report

import (
	_ "embed"
	"fmt"
	"html/template"
	"os"
	"sort"
	"strings"

	"tlsvlanscanner/internal/config"
	"tlsvlanscanner/internal/delta"
	"tlsvlanscanner/internal/plugin"
)

//go:embed dashboard.html.tmpl
var dashboardTemplate string

// Summary mirrors the scan summary the orchestrator computes.
type Summary struct {
	HostsAlive         int
	TargetsScanned     int
	TLSEndpoints       int
	NonCompliantEndpts int
}

// Input is everything the dashboard needs to render.
type Input struct {
	ScanID          string
	VLAN            string
	FinishedAt      string
	DurationSeconds int
	Summary         Summary
	Delta           delta.Result
	Findings        []plugin.Finding
	Exceptions      []config.Exception
}

// view is the shape the template consumes.
type view struct {
	Input
	NewFindings   []plugin.Finding
	OpenFindings  []plugin.Finding
	FixedFindings []plugin.Finding
	Groups        []groupView
	Hosts         []hostView
}

type groupView struct {
	Title     string
	Advice    string
	Findings  int
	Endpoints []string
}

type hostView struct {
	Host        string
	Count       int
	TopSeverity string
	Ports       []string
}

// Render writes the dashboard to path.
func Render(path string, in Input) error {
	funcs := template.FuncMap{
		// dict lets the shared row template be reused with different column configurations without duplicating the markup.
		"dict": func(values ...interface{}) (map[string]interface{}, error) {
			if len(values)%2 != 0 {
				return nil, fmt.Errorf("dict requires an even number of arguments")
			}
			m := make(map[string]interface{}, len(values)/2)
			for i := 0; i < len(values); i += 2 {
				key, ok := values[i].(string)
				if !ok {
					return nil, fmt.Errorf("dict keys must be strings")
				}
				m[key] = values[i+1]
			}
			return m, nil
		},
		"hasWarn": func(s string) bool { return strings.HasPrefix(s, "WARNING") },
	}

	tmpl, err := template.New("dashboard").Funcs(funcs).Parse(dashboardTemplate)
	if err != nil {
		return fmt.Errorf("parsing dashboard template: %w", err)
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0640)
	if err != nil {
		return err
	}
	defer f.Close()

	return tmpl.Execute(f, buildView(in))
}

func buildView(in Input) view {
	v := view{Input: in}

	for _, f := range in.Findings {
		switch f.Status {
		case plugin.StatusNew:
			v.NewFindings = append(v.NewFindings, f)
		case plugin.StatusFixed:
			v.FixedFindings = append(v.FixedFindings, f)
		default:
			v.OpenFindings = append(v.OpenFindings, f)
		}
	}

	sortBySeverity(v.NewFindings)
	// Sort the backlog here rather than trusting the order it arrived in.
	sort.SliceStable(v.OpenFindings, func(i, j int) bool {
		return v.OpenFindings[i].DaysOpen > v.OpenFindings[j].DaysOpen
	})
	sortBySeverity(v.FixedFindings)
	v.Groups = buildGroups(in.Findings)
	v.Hosts = buildHosts(in.Findings)
	return v
}

var severityRank = map[plugin.Severity]int{
	plugin.SeverityCritical: 0,
	plugin.SeverityHigh:     1,
	plugin.SeverityMedium:   2,
	plugin.SeverityLow:      3,
	plugin.SeverityInfo:     4,
}

func sortBySeverity(fs []plugin.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		return severityRank[fs[i].Severity] < severityRank[fs[j].Severity]
	})
}

// groupTitles turn the internal group key into language a reader who has never seen the tool can act on.
var groupTitles = map[string]struct{ title, advice string }{
	"disable-legacy-tls-safe": {
		"Disable obsolete TLS — safe to apply directly",
		"These endpoints already negotiate TLS 1.2 or 1.3. Removing TLS 1.0 and 1.1 from the server or load balancer configuration will not disconnect existing clients. Verify with a test connection after the change.",
	},
	"enable-modern-tls-first": {
		"Enable TLS 1.2 before disabling anything",
		"These endpoints support no modern TLS version. Disabling the obsolete protocol without first enabling TLS 1.2 will take the service offline. Enable TLS 1.2 with a compatible cipher suite, confirm clients connect, and only then remove the obsolete versions. Legacy or embedded clients may need upgrading first.",
	},
}

func buildGroups(findings []plugin.Finding) []groupView {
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

	var out []groupView
	for key, g := range groups {
		meta, ok := groupTitles[key]
		if !ok {
			meta.title, meta.advice = key, ""
		}
		eps := make([]string, 0, len(g.endpoints))
		for e := range g.endpoints {
			eps = append(eps, e)
		}
		sort.Strings(eps)
		out = append(out, groupView{
			Title: meta.title, Advice: meta.advice,
			Findings: g.count, Endpoints: eps,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Findings > out[j].Findings })
	return out
}

func buildHosts(findings []plugin.Finding) []hostView {
	type acc struct {
		count int
		top   plugin.Severity
		ports map[string]bool
	}
	hosts := map[string]*acc{}

	for _, f := range findings {
		if f.Status == plugin.StatusFixed || f.Severity == plugin.SeverityInfo {
			continue
		}
		h, ok := hosts[f.Host]
		if !ok {
			h = &acc{top: plugin.SeverityInfo, ports: map[string]bool{}}
			hosts[f.Host] = h
		}
		h.count++
		h.ports[fmt.Sprint(f.Port)] = true
		if severityRank[f.Severity] < severityRank[h.top] {
			h.top = f.Severity
		}
	}

	var out []hostView
	for host, h := range hosts {
		ports := make([]string, 0, len(h.ports))
		for p := range h.ports {
			ports = append(ports, p)
		}
		sort.Strings(ports)
		out = append(out, hostView{
			Host: host, Count: h.count,
			TopSeverity: string(h.top), Ports: ports,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Host < out[j].Host
	})
	return out
}
