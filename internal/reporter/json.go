package reporter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Aycan214/packgo/internal/scanner"
	"github.com/Aycan214/packgo/internal/version"
)

// SchemaVersion versions the JSON report format. The top-level fields and
// the finding fields shared with vulngo keep its names; gates has tensgo's
// format.
const SchemaVersion = "1.0.0"

type jsonTool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type jsonSummary struct {
	Total      int            `json:"total"`
	New        int            `json:"new"`
	Files      int            `json:"files"`
	Suppressed int            `json:"suppressed"`
	BySeverity map[string]int `json:"by_severity"`
	// ToVerify counts findings a person should check first.
	ToVerify int `json:"to_verify"`
}

type jsonReport struct {
	SchemaVersion string                `json:"schema_version"`
	Tool          jsonTool              `json:"tool"`
	Target        string                `json:"target"`
	StartedAt     string                `json:"started_at"`
	FinishedAt    string                `json:"finished_at"`
	DurationMs    int64                 `json:"duration_ms"`
	Interrupted   bool                  `json:"interrupted"`
	Baseline      bool                  `json:"baseline_applied"`
	Offline       bool                  `json:"offline"`
	Coverage      scanner.Coverage      `json:"coverage"`
	Summary       jsonSummary           `json:"summary"`
	Readiness     scanner.Readiness     `json:"readiness"`
	Gate          scanner.GateResult    `json:"gate"`
	Gates         []scanner.Limit       `json:"gates"`
	Checks        []scanner.CheckResult `json:"checks"`
	Plan          []scanner.Step        `json:"plan"`
	Packages      []scanner.Package     `json:"packages"`
	Sources       []scanner.Source      `json:"sources"`
	Findings      []scanner.Finding     `json:"findings"`
	Suppressed    []scanner.Accepted    `json:"suppressed"`
	Notes         []string              `json:"notes,omitempty"`
}

// list keeps an empty list "[]" instead of "null" in the JSON.
func list[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// RenderJSON serializes the report as indented JSON.
func RenderJSON(rep *scanner.Report, gates scanner.Gates) ([]byte, error) {
	counts := rep.Counts()
	bySev := make(map[string]int, len(scanner.AllSeverities))
	for _, s := range scanner.AllSeverities {
		bySev[s.String()] = counts[s]
	}
	return encodeJSON(jsonReport{
		SchemaVersion: SchemaVersion,
		Tool:          jsonTool{Name: "packgo", Version: version.String()},
		Target:        rep.Target,
		StartedAt:     rep.StartedAt.UTC().Format(time.RFC3339),
		FinishedAt:    rep.FinishedAt.UTC().Format(time.RFC3339),
		DurationMs:    rep.Duration().Milliseconds(),
		Interrupted:   rep.Interrupted,
		Baseline:      rep.BaselineApplied,
		Offline:       rep.Offline,
		Coverage:      rep.Coverage,
		Summary: jsonSummary{Total: counts.Total(), New: rep.NewCount(), Files: len(rep.Coverage.Manifests) + len(rep.Coverage.Lockfiles),
			Suppressed: len(rep.Accepted), BySeverity: bySev, ToVerify: rep.ToVerify()},
		Readiness:  scanner.ComputeReadiness(rep),
		Gate:       gates.Severity,
		Gates:      list(gates.Limits),
		Checks:     list(rep.Checks),
		Plan:       list(rep.Plan),
		Packages:   list(rep.Packages),
		Sources:    list(rep.Sources),
		Findings:   list(rep.Findings),
		Suppressed: list(rep.Accepted),
		Notes:      Notes(rep),
	})
}

func encodeJSON(doc any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// LoadBaseline reads the finding fingerprints of a previous JSON report.
func LoadBaseline(path string) (map[string]bool, error) {
	path = strings.TrimSpace(path)
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read baseline %q: %w", path, err)
	}
	var doc struct {
		SchemaVersion string `json:"schema_version"`
		Tool          struct {
			Name string `json:"name"`
		} `json:"tool"`
		Findings []struct {
			Fingerprint string `json:"fingerprint"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse baseline %q: %w", path, err)
	}
	if doc.Tool.Name != "packgo" || doc.SchemaVersion == "" {
		return nil, fmt.Errorf("baseline %q is not a packgo JSON report (generate one with --output-format json)", path)
	}
	known := make(map[string]bool, len(doc.Findings))
	for _, f := range doc.Findings {
		if f.Fingerprint != "" {
			known[f.Fingerprint] = true
		}
	}
	return known, nil
}
