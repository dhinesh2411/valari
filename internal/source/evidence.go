package source

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)

// Candidate is one source-code security candidate.
type Candidate struct {
	Title              string `json:"title"`
	Severity           string `json:"severity"`
	CWE                string `json:"cwe"`
	VulnerabilityClass string `json:"vulnerability_class,omitempty"`
	File               string `json:"file"`
	Line               int    `json:"line"`
	EndLine            int    `json:"end_line"`
	Summary            string `json:"summary"`
	Evidence           string `json:"evidence"`
	DataFlow           string `json:"data_flow"`
	Impact             string `json:"impact"`
	Remediation        string `json:"remediation"`
}

var cweRE = regexp.MustCompile(`^CWE-\d+$`)

// ValidateCandidate checks shape and range constraints before evidence checks.
func ValidateCandidate(c Candidate) error {
	if strings.TrimSpace(c.Title) == "" || len(c.Title) > 500 {
		return fmt.Errorf("title must be 1-500 chars")
	}
	switch c.Severity {
	case "critical", "high", "medium", "low":
	default:
		return fmt.Errorf("severity must be critical, high, medium or low")
	}
	if !cweRE.MatchString(strings.ToUpper(strings.TrimSpace(c.CWE))) {
		return fmt.Errorf("cwe must look like CWE-123")
	}
	if strings.TrimSpace(c.File) == "" || strings.TrimSpace(c.Evidence) == "" {
		return fmt.Errorf("file and evidence are required")
	}
	if c.Line < 1 || c.EndLine < c.Line || c.EndLine-c.Line > 160 {
		return fmt.Errorf("invalid line range")
	}
	if len(c.Summary) > 6000 || len(c.Evidence) > 8000 || len(c.DataFlow) > 6000 || len(c.Impact) > 4000 || len(c.Remediation) > 6000 {
		return fmt.Errorf("candidate field too long")
	}
	return nil
}

// CheckEvidence verifies that the cited evidence is verbatim in the snapshot
// at the cited path/line range. It returns nil when valid.
func CheckEvidence(s *Snapshot, c Candidate) error {
	if s == nil {
		return fmt.Errorf("no source snapshot")
	}
	src, ok := s.Files[c.File]
	if !ok {
		return fmt.Errorf("cited file %q is outside the source snapshot", c.File)
	}
	lines := strings.Split(src, "\n")
	if c.Line < 1 || c.EndLine < c.Line || c.EndLine > len(lines) || c.EndLine-c.Line > 160 {
		return fmt.Errorf("cited line range is invalid")
	}
	selected := strings.Join(lines[c.Line-1:c.EndLine], "\n")
	if !strings.Contains(normalizeNewlines(selected), normalizeNewlines(strings.TrimSpace(c.Evidence))) {
		return fmt.Errorf("cited evidence does not match the source at lines %d-%d", c.Line, c.EndLine)
	}
	return nil
}

func normalizeNewlines(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\r", "\n")
}

// CanonicalizeEvidence restores exact source text and relocates an exact quote
// only when there is one unique contiguous trimmed match in the same file.
// Ambiguous, invented or inexact evidence is left untouched so CheckEvidence
// rejects it.
func CanonicalizeEvidence(s *Snapshot, c Candidate) Candidate {
	if s == nil {
		return c
	}
	if CheckEvidence(s, c) == nil {
		// Keep the model's quote but restore exact indentation from source.
		lines := strings.Split(s.Files[c.File], "\n")
		if c.Line >= 1 && c.EndLine <= len(lines) && c.Line <= c.EndLine {
			c.Evidence = strings.Join(lines[c.Line-1:c.EndLine], "\n")
		}
		return c
	}
	src, ok := s.Files[c.File]
	if !ok {
		return c
	}
	quoted := strings.Split(strings.TrimSpace(normalizeNewlines(c.Evidence)), "\n")
	if len(quoted) == 0 || len(quoted) > 161 {
		return c
	}
	for i := range quoted {
		quoted[i] = strings.TrimSpace(quoted[i])
	}
	sourceLines := strings.Split(normalizeNewlines(src), "\n")
	var matches []int
	for start := 0; start+len(quoted) <= len(sourceLines); start++ {
		ok := true
		for i := range quoted {
			if strings.TrimSpace(sourceLines[start+i]) != quoted[i] {
				ok = false
				break
			}
		}
		if ok {
			matches = append(matches, start)
		}
	}
	if len(matches) == 1 {
		start := matches[0]
		c.Line = start + 1
		c.EndLine = start + len(quoted)
		c.Evidence = strings.Join(sourceLines[start:start+len(quoted)], "\n")
	}
	return c
}

// Fingerprint is the stable duplicate key for a candidate.
func Fingerprint(c Candidate) string {
	norm := strings.Join(strings.Fields(c.Evidence), " ")
	h := sha256.Sum256([]byte(c.File + "\x00" + strings.ToUpper(strings.TrimSpace(c.CWE)) + "\x00" + norm))
	return hex.EncodeToString(h[:])[:16]
}
