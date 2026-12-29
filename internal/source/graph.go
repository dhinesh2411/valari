package source

import (
	"path"
	"regexp"
	"sort"
	"strings"
)

// Route is one statically discovered route handler.
type Route struct {
	Path    string   `json:"path"`
	File    string   `json:"file"`
	Line    int      `json:"line"`
	Methods []string `json:"methods,omitempty"`
	Source  string   `json:"source,omitempty"`
}

// Graph is the static source navigation graph (leads only, never proof of reachability).
type Graph struct {
	Imports       map[string][]string
	Callers       map[string][]string
	Routes        []Route
	ImportEdges   int
	RouteHandlers int
}

var (
	jsImportRE = regexp.MustCompile(`(?:from\s*|require\s*\(\s*|import\s*\(\s*|import\s*)["']([^"']+)["']`)
	goImportRE = regexp.MustCompile(`(?m)^\s*(?:[A-Za-z0-9_.]+\s+)?"([^"]+)"\s*$`)
	expressRE  = regexp.MustCompile(`(?i)\b(?:app|router|server|api)\s*\.\s*(get|post|put|patch|delete|head|options|all)\s*\(\s*["'\x60]([^"'\x60]+)["'\x60]`)
	flaskRE    = regexp.MustCompile(`(?i)@\w+\s*\.\s*(route|get|post|put|patch|delete)\s*\(\s*["']([^"']+)["']`)
	goHandleRE = regexp.MustCompile(`(?i)\b(?:HandleFunc|Handle|registerRoute)\s*\(\s*"(?:([A-Z]+)\s+)?(/[^"]*)"`)
	nextFuncRE = regexp.MustCompile(`(?m)^\s*export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b`)
)

var jsExts = []string{"", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", "/index.ts", "/index.tsx", "/index.js", "/index.jsx"}

// BuildGraph extracts import edges, callers and route handlers from a snapshot.
func BuildGraph(s *Snapshot) *Graph {
	g := &Graph{Imports: map[string][]string{}, Callers: map[string][]string{}}
	if s == nil {
		return g
	}
	for _, file := range s.Order {
		src := s.Files[file]
		targets := map[string]bool{}
		// JavaScript/TypeScript imports and requires.
		if isJSFamily(file) {
			for _, m := range jsImportRE.FindAllStringSubmatch(src, -1) {
				spec := m[1]
				var bases []string
				if strings.HasPrefix(spec, ".") {
					bases = []string{path.Clean(path.Join(path.Dir(file), spec))}
				} else if strings.HasPrefix(spec, "@/") {
					bases = []string{path.Clean(strings.TrimPrefix(spec, "@/")), "src/" + path.Clean(strings.TrimPrefix(spec, "@/"))}
				} else {
					continue
				}
				for _, base := range bases {
					if target := resolveSourceFile(s, base); target != "" {
						targets[target] = true
						break
					}
				}
			}
		}
		if strings.HasSuffix(file, ".go") {
			for _, m := range goImportRE.FindAllStringSubmatch(src, -1) {
				// Only map imports that point at repository-local paths; external packages are ignored.
				if strings.HasPrefix(m[1], "github.com/") || strings.HasPrefix(m[1], ".") {
					continue
				}
				for _, cand := range []string{m[1] + ".go", m[1] + "/main.go"} {
					if _, ok := s.Files[cand]; ok {
						targets[cand] = true
					}
				}
			}
		}
		list := make([]string, 0, len(targets))
		for t := range targets {
			list = append(list, t)
			g.Callers[t] = append(g.Callers[t], file)
			g.ImportEdges++
		}
		sort.Strings(list)
		g.Imports[file] = list
		// Routes.
		lines := strings.Split(src, "\n")
		for i, line := range lines {
			for _, m := range expressRE.FindAllStringSubmatch(line, -1) {
				g.addRoute(m[2], file, i+1, strings.ToUpper(m[1]), "express")
			}
			for _, m := range flaskRE.FindAllStringSubmatch(line, -1) {
				method := strings.ToUpper(m[1])
				if method == "ROUTE" {
					method = "GET"
				}
				g.addRoute(m[2], file, i+1, method, "flask")
			}
			for _, m := range goHandleRE.FindAllStringSubmatch(line, -1) {
				method := strings.ToUpper(m[1])
				if method == "" {
					method = "ANY"
				}
				g.addRoute(m[2], file, i+1, method, "go")
			}
		}
		if nextFuncRE.MatchString(src) && (strings.HasSuffix(file, "route.ts") || strings.HasSuffix(file, "route.js") || strings.HasSuffix(file, "route.tsx") || strings.HasSuffix(file, "route.mjs")) {
			for i, line := range lines {
				if m := nextFuncRE.FindStringSubmatch(line); len(m) > 1 {
					routePath := "/" + strings.TrimSuffix(strings.TrimPrefix(file, "app/"), "/route.ts")
					routePath = strings.TrimSuffix(routePath, "/route.js")
					routePath = strings.TrimSuffix(routePath, "/route.tsx")
					routePath = strings.ReplaceAll(routePath, "[...", "{...")
					routePath = regexp.MustCompile(`\[([^\]]+)\]`).ReplaceAllString(routePath, "{$1}")
					g.addRoute(routePath, file, i+1, m[1], "next")
				}
			}
		}
	}
	sort.Slice(g.Routes, func(i, j int) bool {
		if g.Routes[i].Path != g.Routes[j].Path {
			return g.Routes[i].Path < g.Routes[j].Path
		}
		return g.Routes[i].File < g.Routes[j].File
	})
	g.RouteHandlers = len(g.Routes)
	return g
}

func (g *Graph) addRoute(routePath, file string, line int, method, source string) {
	if routePath == "" {
		return
	}
	for i := range g.Routes {
		if g.Routes[i].Path == routePath && g.Routes[i].File == file {
			for _, m := range g.Routes[i].Methods {
				if m == method {
					return
				}
			}
			g.Routes[i].Methods = append(g.Routes[i].Methods, method)
			return
		}
	}
	g.Routes = append(g.Routes, Route{Path: routePath, File: file, Line: line, Methods: []string{method}, Source: source})
}

func isJSFamily(file string) bool {
	switch path.Ext(file) {
	case ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte":
		return true
	}
	return false
}

func resolveSourceFile(s *Snapshot, base string) string {
	for _, ext := range jsExts {
		if _, ok := s.Files[base+ext]; ok {
			return base + ext
		}
	}
	return ""
}

// Neighbors returns static imports and callers for one snapshot path.
func (g *Graph) Neighbors(file string, offset int) map[string]any {
	if _, ok := g.Imports[file]; !ok {
		if len(g.Callers[file]) == 0 {
			return map[string]any{"error": "path is outside the source snapshot"}
		}
	}
	type edge struct {
		Kind string `json:"kind"`
		File string `json:"file"`
	}
	edges := []edge{}
	for _, t := range g.Imports[file] {
		edges = append(edges, edge{"imports", t})
	}
	for _, c := range g.Callers[file] {
		edges = append(edges, edge{"imported_by", c})
	}
	if offset < 0 {
		offset = 0
	}
	if offset > len(edges) {
		offset = len(edges)
	}
	end := offset + 100
	if end > len(edges) {
		end = len(edges)
	}
	var next any
	if end < len(edges) {
		next = end
	}
	routes := []Route{}
	for _, r := range g.Routes {
		if r.File == file {
			routes = append(routes, r)
		}
	}
	return map[string]any{
		"path": file, "edges": edges[offset:end], "total": len(edges), "next_offset": next,
		"routes": routes, "note": "static leads; verify guards, callers and reachability in source",
	}
}
