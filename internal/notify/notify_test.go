package notify

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestNotifierDisabledIsNoop(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	}))
	defer srv.Close()
	n := New("", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if n.Enabled() {
		t.Fatal("empty URL notifier reports enabled")
	}
	n.Send(context.Background(), "finding.created", map[string]any{"text": "ignored"})
	var nilNotifier *Notifier
	if nilNotifier.Enabled() {
		t.Fatal("nil notifier reports enabled")
	}
	nilNotifier.Send(context.Background(), "finding.created", nil)
	if hits.Load() != 0 {
		t.Fatal("disabled notifier sent a request")
	}
}

func TestNotifierPostsSlackCompatiblePayload(t *testing.T) {
	type captured struct {
		text  string
		event string
		id    string
		ct    string
	}
	ch := make(chan captured, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		text, _ := payload["text"].(string)
		event, _ := payload["event"].(string)
		id, _ := payload["finding_id"].(string)
		ch <- captured{text: text, event: event, id: id, ct: r.Header.Get("Content-Type")}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	n := New("  "+srv.URL+"  ", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if !n.Enabled() || n.URL != srv.URL {
		t.Fatalf("notifier URL = %q enabled=%v", n.URL, n.Enabled())
	}
	if n.Client == nil || n.Client.Timeout <= 0 {
		t.Fatal("notifier client missing timeout")
	}
	n.Send(context.Background(), "finding.created", map[string]any{
		"text": "Critical finding", "finding_id": "f-1", "severity": "critical",
	})
	select {
	case got := <-ch:
		if got.text != "Critical finding" || got.event != "finding.created" || got.id != "f-1" {
			t.Fatalf("payload = %+v", got)
		}
		if got.ct != "application/json" {
			t.Fatalf("content-type = %q", got.ct)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("webhook not received")
	}

	// Without an explicit text field the event name becomes the default text.
	n.Send(context.Background(), "approval.pending", map[string]any{"approval_id": "a-1"})
	select {
	case got := <-ch:
		if got.text != "Valari: approval.pending" {
			t.Fatalf("default text = %q", got.text)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("second webhook not received")
	}
}

func TestNotifierUnreachableDoesNotPanic(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close() // closed port: the one outbound attempt must fail gracefully
	n := New(url, slog.New(slog.NewTextHandler(io.Discard, nil)))
	n.Send(context.Background(), "finding.created", map[string]any{"text": "x"})
}
