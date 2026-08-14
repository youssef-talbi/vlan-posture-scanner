// Package delta compares a scan against the previous run so a report can lead with what changed rather than restating the full backlog every night.
package delta

import (
	"time"

	"tlsvlanscanner/internal/plugin"
)

// Baseline is the previous scan of the same segment, that this run is compared against.
type Baseline struct {
	ScanID   string
	Findings []plugin.Finding
	// TakenAt bounds how recent a "new" finding really is.
	TakenAt time.Time
}

// Result holds the comparison between two scans.
type Result struct {
	// New findings appeared since the previous scan.
	New []plugin.Finding `json:"new"`
	// Fixed findings were present previously and are now gone.
	Fixed []plugin.Finding `json:"fixed"`
	// Persisting findings were present in both scans, ordered oldest first so the longest-outstanding issues surface.
	Persisting []plugin.Finding `json:"persisting"`

	Counts Counts `json:"counts"`
	// PreviousScanID identifies the baseline used.
	PreviousScanID string `json:"previousScanId,omitempty"`
	// IsBaseline is true on a first scan.
	IsBaseline        bool   `json:"isBaseline"`
	PreviousScanAt    string `json:"previousScanAt,omitempty"`
	DaysSincePrevious int    `json:"daysSincePrevious"`
}

type Counts struct {
	New        int `json:"new"`
	Fixed      int `json:"fixed"`
	Persisting int `json:"persisting"`
	// NewHighOrCritical is the number that justifies waking someone.
	NewHighOrCritical int `json:"newHighOrCritical"`
	// OldestOpenDays is the age of the longest-outstanding finding.
	OldestOpenDays int `json:"oldestOpenDays"`
}

// Compare classifies current findings against the previous scan and returns them with Status.
func Compare(current []plugin.Finding, base Baseline, now time.Time) Result {
	previous := base.Findings

	prevByKey := make(map[string]plugin.Finding, len(previous))
	for _, f := range previous {
		prevByKey[f.Key()] = f
	}

	res := Result{
		IsBaseline:     len(previous) == 0 && base.ScanID == "",
		PreviousScanID: base.ScanID,
	}
	if !base.TakenAt.IsZero() {
		res.PreviousScanAt = base.TakenAt.UTC().Format(time.RFC3339)
		res.DaysSincePrevious = daysBetween(base.TakenAt, now)
	}

	currentKeys := make(map[string]bool, len(current))

	for _, f := range current {
		currentKeys[f.Key()] = true

		prev, existed := prevByKey[f.Key()]
		if existed {
			f.Status = plugin.StatusPersisting
			// Carry the original sighting forward so age accumulates across runs instead of resetting each night.
			f.FirstSeen = prev.FirstSeen
			if f.FirstSeen.IsZero() {
				f.FirstSeen = prev.Timestamp
			}
		} else {
			f.Status = plugin.StatusNew
			f.FirstSeen = f.Timestamp
			if f.FirstSeen.IsZero() {
				f.FirstSeen = now
			}
		}

		f.DaysOpen = daysBetween(f.FirstSeen, now)

		if f.Status == plugin.StatusNew {
			res.New = append(res.New, f)
			if f.Severity == plugin.SeverityHigh || f.Severity == plugin.SeverityCritical {
				res.Counts.NewHighOrCritical++
			}
		} else {
			res.Persisting = append(res.Persisting, f)
		}

		if f.DaysOpen > res.Counts.OldestOpenDays {
			res.Counts.OldestOpenDays = f.DaysOpen
		}
	}

	// Anything present last time but absent now has been resolved.
	for _, f := range previous {
		if currentKeys[f.Key()] {
			continue
		}
		f.Status = plugin.StatusFixed
		f.DaysOpen = daysBetween(f.FirstSeen, now)
		res.Fixed = append(res.Fixed, f)
	}

	sortByAgeDesc(res.Persisting)

	res.Counts.New = len(res.New)
	res.Counts.Fixed = len(res.Fixed)
	res.Counts.Persisting = len(res.Persisting)

	return res
}

// Merge returns every finding from the comparison in a single slice.
func (r Result) Merge() []plugin.Finding {
	out := make([]plugin.Finding, 0, len(r.New)+len(r.Persisting)+len(r.Fixed))
	out = append(out, r.New...)
	out = append(out, r.Persisting...)
	out = append(out, r.Fixed...)
	return out
}

func daysBetween(from, to time.Time) int {
	if from.IsZero() {
		return 0
	}
	d := int(to.Sub(from).Hours() / 24)
	if d < 0 {
		return 0
	}
	return d
}

// sortByAgeDesc puts the longest-outstanding findings first.
func sortByAgeDesc(findings []plugin.Finding) {
	for i := 1; i < len(findings); i++ {
		for j := i; j > 0 && findings[j].DaysOpen > findings[j-1].DaysOpen; j-- {
			findings[j], findings[j-1] = findings[j-1], findings[j]
		}
	}
}
