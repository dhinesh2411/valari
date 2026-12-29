package source

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestParseAllowedRootsCanonicalizesAndSkipsMissing(t *testing.T) {
	base := t.TempDir()
	realBase, err := filepath.EvalSymlinks(base)
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(base, link); err != nil {
		t.Fatal(err)
	}
	got := ParseAllowedRoots(" " + base + " , " + link + " , , " + filepath.Join(base, "missing") + " ")
	if len(got) != 1 || got[0] != realBase {
		t.Fatalf("ParseAllowedRoots = %v, want [%s]", got, realBase)
	}
	if got := ParseAllowedRoots(""); len(got) != 0 {
		t.Fatalf("empty allowlist = %v", got)
	}
}

func TestResolveAllowedRootBlocksTraversalAndSymlinkEscape(t *testing.T) {
	base := t.TempDir()
	if err := os.MkdirAll(filepath.Join(base, "repo", "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "escape")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}
	allowed := ParseAllowedRoots(base)

	inside, err := ResolveAllowedRoot(filepath.Join(base, "repo"), allowed)
	if err != nil {
		t.Fatalf("inside root rejected: %v", err)
	}
	if inside != filepath.Join(allowed[0], "repo") {
		t.Fatalf("resolved root = %q", inside)
	}
	if _, err := ResolveAllowedRoot(link, allowed); !errors.Is(err, ErrRootOutsideAllowlist) {
		t.Fatalf("symlink escape err = %v, want ErrRootOutsideAllowlist", err)
	}
	if _, err := ResolveAllowedRoot(filepath.Join(base, "repo", "..", ".."), allowed); !errors.Is(err, ErrRootOutsideAllowlist) {
		t.Fatalf("dot-dot traversal err = %v, want ErrRootOutsideAllowlist", err)
	}
	if _, err := ResolveAllowedRoot(secret, allowed); err == nil {
		t.Fatal("file path accepted as source root")
	}
	// A sibling directory sharing a string prefix must not match.
	sibling := base + "2"
	if err := os.MkdirAll(sibling, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveAllowedRoot(sibling, allowed); !errors.Is(err, ErrRootOutsideAllowlist) {
		t.Fatalf("prefix-sibling err = %v, want ErrRootOutsideAllowlist", err)
	}
	if _, err := ResolveAllowedRoot(base, nil); !errors.Is(err, ErrNoAllowedRoots) {
		t.Fatalf("no allowlist err = %v, want ErrNoAllowedRoots", err)
	}
	if _, err := ResolveAllowedRoot("", allowed); err == nil {
		t.Fatal("empty root accepted")
	}
}
