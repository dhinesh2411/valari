package source

import (
	"fmt"
	"sort"
	"strings"
)

const (
	maxBatchChars    = 32000
	maxBatchSegments = 6
	maxSegmentChars  = 16000
)

// Segment is one contiguous character range of a source file.
type Segment struct {
	Path      string `json:"path"`
	From      int    `json:"from"`
	To        int    `json:"to"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
	Key       string `json:"key"`
}

// Batch is a bounded packet of source segments sent to one review agent.
type Batch struct {
	Index    int       `json:"index"`
	Segments []Segment `json:"segments"`
	Chars    int       `json:"chars"`
}

// SourcePriority ranks files: manifests/config (0), auth/routes/server code (1),
// regular source (2), tests/docs/fixtures (3).
func SourcePriority(file string) int {
	base := strings.ToLower(pathBase(file))
	lower := strings.ToLower(file)
	if strings.Contains(lower, "/test/") || strings.Contains(lower, "/tests/") || strings.Contains(lower, "/__tests__/") ||
		strings.Contains(lower, "/docs/") || strings.Contains(lower, "/fixtures/") ||
		strings.HasSuffix(base, ".md") || strings.HasSuffix(base, ".test.ts") || strings.HasSuffix(base, ".test.js") ||
		strings.HasSuffix(base, ".spec.ts") || strings.HasSuffix(base, ".spec.js") || strings.HasSuffix(base, "_test.go") {
		return 3
	}
	switch base {
	case "package.json", "pyproject.toml", "go.mod", "cargo.toml", "gemfile", "composer.json", "requirements.txt", "dockerfile":
		return 0
	}
	if strings.HasPrefix(base, "next.config.") || strings.HasPrefix(base, "tsconfig") ||
		strings.HasPrefix(base, "vite.config") || strings.HasPrefix(base, "webpack.config") || strings.HasPrefix(base, ".env") {
		return 0
	}
	for _, marker := range []string{"/auth", "/middleware", "/api/", "/routes", "/controllers", "/server", "/services", "/lib/"} {
		if strings.Contains(lower, marker) || strings.HasPrefix(lower, strings.TrimPrefix(marker, "/")) {
			return 1
		}
	}
	return 2
}

func pathBase(p string) string {
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}

// OrderedPaths returns source paths in review priority order.
func OrderedPaths(s *Snapshot) []string {
	paths := append([]string(nil), s.Order...)
	sort.SliceStable(paths, func(i, j int) bool {
		pi, pj := SourcePriority(paths[i]), SourcePriority(paths[j])
		if pi != pj {
			return pi < pj
		}
		return paths[i] < paths[j]
	})
	return paths
}

// Plan covers every source character with bounded segments and batches; long
// files are split, never silently clipped.
func Plan(s *Snapshot) []Batch {
	var batches []Batch
	var cur []Segment
	curChars := 0
	flush := func() {
		if len(cur) > 0 {
			batches = append(batches, Batch{Index: len(batches) + 1, Segments: cur, Chars: curChars})
			cur = nil
			curChars = 0
		}
	}
	for _, file := range OrderedPaths(s) {
		src := s.Files[file]
		from := 0
		for from < len(src) || (len(src) == 0 && from == 0) {
			to := from + maxSegmentChars
			if to > len(src) {
				to = len(src)
			}
			if to < len(src) {
				if nl := strings.LastIndex(src[:to], "\n"); nl > from+8000 {
					to = nl + 1
				}
			}
			seg := Segment{
				Path: file, From: from, To: to,
				StartLine: 1 + strings.Count(src[:from], "\n"),
				EndLine:   1 + strings.Count(src[:to], "\n"),
				Key:       fmt.Sprintf("%s@%d:%d", file, from, to),
			}
			if len(src) == 0 {
				seg.StartLine, seg.EndLine = 1, 1
			}
			segChars := to - from
			if len(cur) > 0 && (curChars+segChars > maxBatchChars || len(cur) >= maxBatchSegments) {
				flush()
			}
			cur = append(cur, seg)
			curChars += segChars
			if len(src) == 0 {
				break
			}
			from = to
			if from >= len(src) {
				break
			}
		}
	}
	flush()
	return batches
}

// SegmentSource returns the source lines of one segment prefixed with line numbers.
func SegmentSource(s *Snapshot, seg Segment) string {
	src, ok := s.Files[seg.Path]
	if !ok {
		return ""
	}
	from, to := seg.From, seg.To
	if from < 0 {
		from = 0
	}
	if to > len(src) {
		to = len(src)
	}
	if from > to {
		return ""
	}
	lines := strings.Split(src[from:to], "\n")
	var b strings.Builder
	for i, line := range lines {
		fmt.Fprintf(&b, "%d: %s\n", seg.StartLine+i, line)
	}
	return b.String()
}

// BatchPrompt renders one source packet for the review agent.
func BatchPrompt(s *Snapshot, b Batch) string {
	var out strings.Builder
	for _, seg := range b.Segments {
		src, ok := s.Files[seg.Path]
		if !ok {
			continue
		}
		from, to := seg.From, seg.To
		if from < 0 {
			from = 0
		}
		if to > len(src) {
			to = len(src)
		}
		if from > to {
			continue
		}
		fmt.Fprintf(&out, "SOURCE %s · lines %d-%d · character range %d-%d\nREVIEW KEY %s\n%sEND SOURCE\n\n",
			seg.Path, seg.StartLine, seg.EndLine, seg.From, seg.To, seg.Key, SegmentSource(s, seg))
	}
	return out.String()
}

// PlanSummary is the compact plan stored on a source scan.
func PlanSummary(s *Snapshot, g *Graph, batches []Batch) map[string]any {
	routes := g.Routes
	if len(routes) > 50 {
		routes = routes[:50]
	}
	segments := 0
	for _, b := range batches {
		segments += len(b.Segments)
	}
	return map[string]any{
		"batches": len(batches), "segments": segments,
		"import_edges": g.ImportEdges, "route_handlers": g.RouteHandlers,
		"routes": routes,
	}
}
