package report

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"tlsvlanscanner/internal/plugin"
)

// CSVRow is one line of the export.
var csvHeader = []string{
	"segment", "host", "port", "severity", "check",
	"versions_accepted", "status", "days_open",
	"remediation_action", "remediation", "compliance",
	"scan_id", "scanned_at",
}

// CSVInput is what the writer needs from a completed scan.
type CSVInput struct {
	Segment    string
	ScanID     string
	ScannedAt  string
	Findings   []plugin.Finding
	ResultsDir string // the segment's own directory
}

// WriteCSV writes two files next to the JSON report.
func WriteCSV(in CSVInput) error {
	rows := buildRows(in)

	snapshot := filepath.Join(in.ResultsDir, in.ScanID+".csv")
	if err := writeRows(snapshot, rows); err != nil {
		return err
	}

	// current.csv drops findings that are resolved as of this scan.
	var open [][]string
	open = append(open, csvHeader)
	for i, r := range rows {
		if i == 0 {
			continue // header already added
		}
		if r[6] == plugin.StatusFixed {
			continue
		}
		open = append(open, r)
	}
	current := filepath.Join(in.ResultsDir, "current.csv")
	return writeRowsRaw(current, open)
}

func buildRows(in CSVInput) [][]string {
	rows := [][]string{csvHeader}

	sorted := append([]plugin.Finding(nil), in.Findings...)
	sort.SliceStable(sorted, func(i, j int) bool {
		return severityRank[sorted[i].Severity] < severityRank[sorted[j].Severity]
	})

	for _, f := range sorted {
		rows = append(rows, []string{
			in.Segment,
			f.Host,
			strconv.Itoa(f.Port),
			string(f.Severity),
			f.CheckName,
			strings.Join(f.AcceptedVersions, " "),
			f.Status,
			strconv.Itoa(f.DaysOpen),
			f.RemediationGroup,
			f.Remediation,
			strings.Join(f.Compliance, "; "),
			in.ScanID,
			in.ScannedAt,
		})
	}
	return rows
}

func writeRows(path string, rows [][]string) error {
	return writeRowsRaw(path, rows)
}

func writeRowsRaw(path string, rows [][]string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0640)
	if err != nil {
		return err
	}
	defer f.Close()

	w := csv.NewWriter(f)
	if err := w.WriteAll(rows); err != nil {
		return err
	}
	w.Flush()
	return w.Error()
}
