package opencode_test

import (
	"os"
	"strings"
	"testing"

	"github.com/dhinesh2411/valari/internal/opencode"
)

func TestEngagementMarkerInEnvAndPlugin(t *testing.T) {
	env := opencode.BuildEnv(opencode.EnvOptions{
		Workspace:    &opencode.Workspace{Root: "/tmp/ws", ConfigDir: "/tmp/ws/cfg", TmpDir: "/tmp/ws/tmp", OutputDir: "/tmp/ws/out"},
		TaskID:       [16]byte{},
		SessionID:    [16]byte{},
		MarkerHeader: "X-Valari-Engagement",
		MarkerValue:  "eng-123",
	})
	joined := strings.Join(env, "\n")
	for _, want := range []string{"VALARI_MARKER_HEADER=X-Valari-Engagement", "VALARI_MARKER_VALUE=eng-123"} {
		if !strings.Contains(joined, want) {
			t.Errorf("env missing %q", want)
		}
	}
	b, err := os.ReadFile("../opencode/plugin/valari.js")
	if err != nil {
		t.Fatal(err)
	}
	plugin := string(b)
	for _, want := range []string{"VALARI_MARKER_HEADER", "MARKER_HEADER", "MARKER_VALUE", "marker_header: MARKER_HEADER", "marker_value: MARKER_VALUE"} {
		if !strings.Contains(plugin, want) {
			t.Errorf("plugin missing marker wiring %q", want)
		}
	}
	bridge, err := os.ReadFile("../../browser-bridge/server.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(bridge), "marker_header") || !strings.Contains(string(bridge), "route.continue({ headers })") {
		t.Errorf("browser bridge missing marker header injection")
	}
}
