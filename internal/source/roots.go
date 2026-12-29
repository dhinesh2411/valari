package source

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// AllowedRootsEnv is the comma-separated allowlist of host directories that
// source scans may read. When unset/empty, source scan creation is disabled.
const AllowedRootsEnv = "VALARI_SOURCE_SCAN_ROOTS"

var (
	// ErrNoAllowedRoots means no source-scan allowlist is configured.
	ErrNoAllowedRoots = errors.New("source scanning is disabled: " + AllowedRootsEnv + " is not configured")
	// ErrRootOutsideAllowlist means the resolved root_path is not within any
	// configured allowlist directory.
	ErrRootOutsideAllowlist = errors.New("root_path is outside the configured source scan roots")
)

// AllowedRootsFromEnv parses VALARI_SOURCE_SCAN_ROOTS and canonicalizes
// each existing directory (resolving symlinks) for containment checks.
func AllowedRootsFromEnv() []string {
	return ParseAllowedRoots(os.Getenv(AllowedRootsEnv))
}

// ParseAllowedRoots parses a comma-separated root allowlist. Missing or
// unresolvable entries are ignored (they can never match a resolved root).
func ParseAllowedRoots(raw string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		abs, err := filepath.Abs(part)
		if err != nil {
			continue
		}
		real, err := filepath.EvalSymlinks(abs)
		if err != nil {
			continue
		}
		real = filepath.Clean(real)
		if !seen[real] {
			seen[real] = true
			out = append(out, real)
		}
	}
	return out
}

// ResolveAllowedRoot validates raw against the allowlist, resolves all
// symlinks with filepath.EvalSymlinks, checks the resolved path is an existing
// directory, and verifies prefix containment inside an allowed root.
func ResolveAllowedRoot(raw string, allowed []string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("root_path is required")
	}
	if len(allowed) == 0 {
		return "", ErrNoAllowedRoots
	}
	abs, err := filepath.Abs(raw)
	if err != nil {
		return "", fmt.Errorf("root_path: %w", err)
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("root_path cannot be resolved: %w", err)
	}
	real = filepath.Clean(real)
	st, err := os.Stat(real)
	if err != nil {
		return "", fmt.Errorf("root_path: %w", err)
	}
	if !st.IsDir() {
		return "", errors.New("root_path must be a directory")
	}
	for _, base := range allowed {
		base = strings.TrimSpace(base)
		if base == "" {
			continue
		}
		if canonical, err := filepath.EvalSymlinks(base); err == nil {
			base = canonical
		}
		base = filepath.Clean(base)
		if withinRoot(real, base) {
			return real, nil
		}
	}
	return "", ErrRootOutsideAllowlist
}

func withinRoot(path, root string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}
