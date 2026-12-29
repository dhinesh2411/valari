package orchestrator

import (
	"errors"
	"testing"
)

func TestSessionAPITokenUsesDynamicCallback(t *testing.T) {
	m := &Manager{token: "static"}
	if got, err := m.sessionAPIToken(); err != nil || got != "static" {
		t.Fatalf("fallback token = %q %v", got, err)
	}
	calls := 0
	m.SetTokenFunc(func() (string, error) {
		calls++
		if calls == 1 {
			return "fresh-1", nil
		}
		return "fresh-2", nil
	})
	got1, err := m.sessionAPIToken()
	if err != nil || got1 != "fresh-1" {
		t.Fatalf("first token = %q %v", got1, err)
	}
	got2, err := m.sessionAPIToken()
	if err != nil || got2 != "fresh-2" {
		t.Fatalf("second token = %q %v", got2, err)
	}
	if got1 == got2 || calls != 2 {
		t.Fatalf("token callback not called per session: calls=%d %q %q", calls, got1, got2)
	}
	m.SetTokenFunc(func() (string, error) { return "", errors.New("signing down") })
	if _, err := m.sessionAPIToken(); err == nil {
		t.Fatal("callback error not propagated")
	}
	m.SetTokenFunc(func() (string, error) { return "   ", nil })
	if _, err := m.sessionAPIToken(); err == nil {
		t.Fatal("empty callback token accepted")
	}
}
