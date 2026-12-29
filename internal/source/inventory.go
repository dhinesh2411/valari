// Package source implements Valari's read-only source-scanning harness:
// safe snapshot/inventory, source graph, coverage planning, evidence checks,
// deterministic recon helpers and WSTG checklist prompts.
package source

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

// Options bounds a source snapshot.
type Options struct {
	MaxFiles     int
	MaxBytes     int64
	MaxFileBytes int
	MaxDepth     int
}

// DefaultOptions returns the safe snapshot defaults.
func DefaultOptions() Options {
	return Options{MaxFiles: 5000, MaxBytes: 64 << 20, MaxFileBytes: 256 << 10, MaxDepth: 128}
}

// Omission records a file or directory deliberately left out of the snapshot.
type Omission struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// Snapshot is an immutable in-memory source snapshot (also copied to disk when
// SnapshotDir is set).
type Snapshot struct {
	Root        string
	SnapshotDir string
	Files       map[string]string
	Order       []string
	Bytes       int64
	Skipped     int
	Limited     bool
	Omissions   []Omission
	Languages   map[string]int
}

// Summary returns the inventory summary stored with a source scan.
func (s *Snapshot) Summary() map[string]any {
	if s == nil {
		return map[string]any{}
	}
	om := s.Omissions
	if len(om) > 50 {
		om = om[:50]
	}
	return map[string]any{
		"files": len(s.Files), "bytes": s.Bytes, "skipped": s.Skipped, "limited": s.Limited,
		"omissions": om, "languages": s.Languages,
	}
}

var excludedDirs = map[string]bool{
	".git": true, ".valari": true, ".openhack": true, ".codex": true, ".claude": true,
	".ssh": true, ".aws": true, ".azure": true, ".gnupg": true, "node_modules": true,
	"vendor": true, ".next": true, "dist": true, "build": true, "out": true, "coverage": true,
	".venv": true, "venv": true, "__pycache__": true, ".cache": true, ".terraform": true,
	"target": true, ".svelte-kit": true, "tmp": true,
}

var allowedExts = map[string]bool{}
var languageByExt = map[string]string{}

func init() {
	exts := strings.Fields(".ts .tsx .js .jsx .mjs .cjs .py .go .rs .rb .php .java .kt .kts .cs .c .h .cpp .hpp .swift .scala .ex .exs .erl .sh .bash .zsh .sql .prisma .graphql .gql .vue .svelte .html .json .yaml .yml .toml .xml .tf .md .conf .config .ini .gradle .r .dart .lua .pl .groovy .ps1 .env.example")
	for _, e := range exts {
		if e == ".env.example" {
			continue
		}
		allowedExts[e] = true
	}
	languageByExt = map[string]string{
		".go": "Go", ".ts": "TypeScript", ".tsx": "TypeScript", ".js": "JavaScript", ".jsx": "JavaScript",
		".mjs": "JavaScript", ".cjs": "JavaScript", ".py": "Python", ".rb": "Ruby", ".php": "PHP",
		".java": "Java", ".kt": "Kotlin", ".kts": "Kotlin", ".cs": "C#", ".rs": "Rust", ".c": "C",
		".h": "C", ".cpp": "C++", ".hpp": "C++", ".swift": "Swift", ".scala": "Scala", ".sh": "Shell",
		".sql": "SQL", ".html": "HTML", ".vue": "Vue", ".svelte": "Svelte", ".json": "JSON",
		".yaml": "YAML", ".yml": "YAML", ".toml": "TOML", ".xml": "XML", ".tf": "Terraform",
		".md": "Markdown", ".dart": "Dart", ".lua": "Lua", ".pl": "Perl", ".ps1": "PowerShell",
	}
}

var secretNames = []string{".npmrc", ".pypirc", ".netrc", "credentials", "id_rsa", "id_ed25519", "id_ecdsa"}
var lockNames = map[string]bool{
	"bun.lockb": true, "bun.lock": true, "package-lock.json": true, "yarn.lock": true,
	"pnpm-lock.yaml": true, "uv.lock": true, "poetry.lock": true, "cargo.lock": true,
}

func isSecretFile(name string) bool {
	lower := strings.ToLower(name)
	if lower == ".env" || strings.HasPrefix(lower, ".env.") || strings.HasPrefix(lower, "credentials.") {
		return true
	}
	for _, n := range secretNames {
		if lower == n || strings.HasPrefix(lower, n+".") {
			return true
		}
	}
	for _, ext := range []string{".pem", ".key", ".p12", ".pfx", ".keystore"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

// ignoreRule is one line from .gitignore or .valariignore.
type ignoreRule struct {
	dir      string
	pattern  string
	negate   bool
	dirOnly  bool
	anchored bool
}

func loadIgnore(dir, name string) []ignoreRule {
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil || len(b) > 64*1024 {
		return nil
	}
	var out []ignoreRule
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimRight(line, "\r")
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		r := ignoreRule{dir: dir, pattern: line}
		if strings.HasPrefix(r.pattern, "!") {
			r.negate = true
			r.pattern = strings.TrimPrefix(r.pattern, "!")
		}
		if strings.HasSuffix(r.pattern, "/") {
			r.dirOnly = true
			r.pattern = strings.TrimSuffix(r.pattern, "/")
		}
		if strings.HasPrefix(r.pattern, "/") {
			r.anchored = true
			r.pattern = strings.TrimPrefix(r.pattern, "/")
		}
		if r.pattern != "" {
			out = append(out, r)
		}
	}
	return out
}

func (r ignoreRule) matches(rel string, isDir bool) bool {
	if r.dirOnly && !isDir {
		// A directory pattern also ignores everything under that directory.
		parts := strings.Split(rel, "/")
		for i := 0; i < len(parts)-1; i++ {
			if matchIgnorePattern(r.pattern, strings.Join(parts[:i+1], "/"), true) {
				return true
			}
		}
		return false
	}
	if r.anchored || strings.Contains(r.pattern, "/") {
		if matchIgnorePattern(r.pattern, rel, isDir) {
			return true
		}
		if !r.anchored {
			// Unanchored path patterns match relative to the .gitignore directory and any suffix.
			if matchIgnorePattern(r.pattern, path.Base(rel), isDir) {
				return true
			}
			if strings.HasPrefix(rel, r.dirRel()) {
				// handled by caller relative path
			}
		}
		return false
	}
	for _, part := range strings.Split(rel, "/") {
		if matchIgnorePattern(r.pattern, part, isDir) {
			return true
		}
	}
	return false
}

func (r ignoreRule) dirRel() string { return "" }

func matchIgnorePattern(pattern, rel string, isDir bool) bool {
	// Support basic ** globbing via path.Match on path and suffix segments.
	if strings.Contains(pattern, "**") {
		parts := strings.Split(pattern, "**")
		if len(parts) == 2 {
			prefix := strings.TrimSuffix(parts[0], "/")
			suffix := strings.TrimPrefix(parts[1], "/")
			if prefix == "" {
				if ok, _ := path.Match(suffix, rel); ok {
					return true
				}
				for _, seg := range strings.Split(rel, "/") {
					if ok, _ := path.Match(suffix, seg); ok {
						return true
					}
				}
				return false
			}
			if strings.HasPrefix(rel, prefix) {
				rest := strings.TrimPrefix(strings.TrimPrefix(rel, prefix), "/")
				if ok, _ := path.Match(suffix, rest); ok {
					return true
				}
			}
		}
	}
	ok, err := path.Match(pattern, rel)
	if err != nil {
		return false
	}
	if ok {
		return true
	}
	if !strings.Contains(pattern, "/") {
		ok, _ = path.Match(pattern, path.Base(rel))
		return ok
	}
	_ = isDir
	return false
}

// Inventory snapshots root into memory. It never follows symlinks and never
// reads files outside root. snapshotDir, when non-empty, receives a read-only
// copy of the snapshot for later inspection.
func Inventory(root, snapshotDir string, opts Options) (*Snapshot, error) {
	if opts.MaxFiles <= 0 {
		opts = DefaultOptions()
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, fmt.Errorf("source root: %w", err)
	}
	st, err := os.Stat(realRoot)
	if err != nil || !st.IsDir() {
		return nil, fmt.Errorf("source root must be an existing directory")
	}
	s := &Snapshot{Root: realRoot, SnapshotDir: snapshotDir, Files: map[string]string{}, Languages: map[string]int{}}
	var totalVisited int
	var rules []ignoreRule

	if snapshotDir != "" {
		if err := os.MkdirAll(snapshotDir, 0o700); err != nil {
			return nil, err
		}
	}

	absSnapshot := ""
	if snapshotDir != "" {
		absSnapshot, _ = filepath.Abs(snapshotDir)
	}

	ignored := func(rel string, isDir bool) bool {
		state := false
		for _, r := range rules {
			// Rules are loaded per-directory; only apply rules from ancestors of rel.
			relDir, err1 := filepath.Rel(r.dir, filepath.Join(realRoot, filepath.FromSlash(rel)))
			if err1 != nil || strings.HasPrefix(relDir, "..") {
				continue
			}
			relForRule := filepath.ToSlash(relDir)
			if r.matches(relForRule, isDir) {
				state = !r.negate
			}
		}
		return state
	}

	var walk func(dir string, depth int) error
	walk = func(dir string, depth int) error {
		if depth > opts.MaxDepth {
			s.Limited = true
			rel, _ := filepath.Rel(realRoot, dir)
			s.Omissions = append(s.Omissions, Omission{Path: filepath.ToSlash(rel), Reason: "directory depth limit"})
			return nil
		}
		// Load ignore files for this directory (root .gitignore/.valariignore are inherited).
		rules = append(rules, loadIgnore(dir, ".gitignore")...)
		rules = append(rules, loadIgnore(dir, ".valariignore")...)
		entries, err := os.ReadDir(dir)
		if err != nil {
			rel, _ := filepath.Rel(realRoot, dir)
			s.Omissions = append(s.Omissions, Omission{Path: filepath.ToSlash(rel), Reason: "unreadable directory"})
			s.Limited = true
			return nil
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, ent := range entries {
			totalVisited++
			if totalVisited > 100000 {
				s.Limited = true
				rel, _ := filepath.Rel(realRoot, dir)
				s.Omissions = append(s.Omissions, Omission{Path: filepath.ToSlash(rel), Reason: "directory entry limit"})
				return nil
			}
			name := ent.Name()
			full := filepath.Join(dir, name)
			rel, _ := filepath.Rel(realRoot, full)
			relSlash := filepath.ToSlash(rel)

			// Do not read our own snapshot copy if it sits under the root.
			if absSnapshot != "" && (full == absSnapshot || strings.HasPrefix(full, absSnapshot+string(filepath.Separator))) {
				continue
			}
			info, lerr := os.Lstat(full)
			if lerr != nil {
				s.Skipped++
				s.Omissions = append(s.Omissions, Omission{Path: relSlash, Reason: "unreadable metadata"})
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 {
				s.Skipped++
				s.Omissions = append(s.Omissions, Omission{Path: relSlash, Reason: "symlink skipped"})
				continue
			}
			isDir := info.IsDir()
			if excludedDirs[name] || ignored(relSlash, isDir) {
				s.Skipped++
				continue
			}
			if isDir {
				if err := walk(full, depth+1); err != nil {
					return err
				}
				continue
			}
			if !info.Mode().IsRegular() {
				s.Skipped++
				continue
			}
			base := filepath.Base(name)
			if isSecretFile(name) || lockNames[strings.ToLower(name)] || strings.HasSuffix(strings.ToLower(name), ".min.js") || strings.HasSuffix(strings.ToLower(name), ".min.css") {
				s.Skipped++
				continue
			}
			ext := strings.ToLower(filepath.Ext(name))
			if !allowedExts[ext] && base != "Dockerfile" && base != "Makefile" && base != "Gemfile" && base != "Procfile" {
				s.Skipped++
				continue
			}
			if len(s.Files) >= opts.MaxFiles || s.Bytes >= opts.MaxBytes {
				s.Limited = true
				s.Omissions = append(s.Omissions, Omission{Path: relSlash, Reason: "snapshot file or byte limit"})
				s.Skipped++
				continue
			}
			if info.Size() > int64(opts.MaxFileBytes) {
				s.Limited = true
				s.Omissions = append(s.Omissions, Omission{Path: relSlash, Reason: "file exceeds source size limit"})
				s.Skipped++
				continue
			}
			data, rerr := safeReadFile(full, opts.MaxFileBytes)
			if rerr != nil {
				s.Limited = true
				s.Skipped++
				s.Omissions = append(s.Omissions, Omission{Path: relSlash, Reason: rerr.Error()})
				continue
			}
			if s.Bytes+int64(len(data)) > opts.MaxBytes {
				s.Limited = true
				s.Omissions = append(s.Omissions, Omission{Path: relSlash, Reason: "snapshot byte limit"})
				s.Skipped++
				continue
			}
			s.Files[relSlash] = string(data)
			s.Bytes += int64(len(data))
			s.Order = append(s.Order, relSlash)
			lang := languageByExt[ext]
			if lang == "" {
				lang = "Other"
			}
			s.Languages[lang]++
			if snapshotDir != "" {
				dst := filepath.Join(snapshotDir, filepath.FromSlash(relSlash))
				if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
					return err
				}
				if err := os.WriteFile(dst, data, 0o600); err != nil {
					return err
				}
			}
		}
		// Pop are not needed for current recursion; rules inherited for children.
		return nil
	}
	if err := walk(realRoot, 0); err != nil {
		return nil, err
	}
	sort.Strings(s.Order)
	return s, nil
}

func safeReadFile(full string, max int) ([]byte, error) {
	lst, err := os.Lstat(full)
	if err != nil {
		return nil, errors.New("unreadable source")
	}
	if !lst.Mode().IsRegular() {
		return nil, errors.New("non-regular file")
	}
	f, err := os.Open(full)
	if err != nil {
		return nil, errors.New("unreadable source")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > int64(max) {
		return nil, errors.New("file too large or changed while reading")
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil || len(data) > max {
		return nil, errors.New("file exceeds source size limit")
	}
	controls := 0
	for _, b := range data {
		if b < 32 && b != 9 && b != 10 && b != 13 {
			controls++
		}
	}
	if controls > 3 && float64(controls) > float64(len(data))*0.01 {
		return nil, errors.New("binary source")
	}
	if !utf8.Valid(data) {
		return nil, errors.New("source is not valid UTF-8")
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, errors.New("binary source")
	}
	return data, nil
}
