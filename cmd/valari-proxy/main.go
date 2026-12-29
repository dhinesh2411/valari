// Command valari-proxy runs the scope-limited egress proxy used by the
// Valari sandbox. In production it runs in a read-only container on the
// internal sandbox network; the agent container's only exit is this proxy.
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/dhinesh2411/valari/internal/egressproxy"
)

func main() {
	addr := os.Getenv("VALARI_PROXY_LISTEN")
	if addr == "" {
		addr = ":3128"
	}
	rps, _ := strconv.ParseFloat(os.Getenv("VALARI_PROXY_RPS"), 64)
	if rps <= 0 {
		rps = 20
	}
	allowPrivate, _ := strconv.ParseBool(os.Getenv("VALARI_PROXY_ALLOW_PRIVATE"))
	scope := []string{}
	for _, s := range strings.Split(os.Getenv("VALARI_PROXY_SCOPE"), ",") {
		if s = strings.TrimSpace(s); s != "" {
			scope = append(scope, s)
		}
	}
	rulesRaw := strings.TrimSpace(os.Getenv("VALARI_PROXY_SCOPE_RULES"))
	if len(scope) == 0 && rulesRaw == "" {
		log.Fatal("VALARI_PROXY_SCOPE_RULES or VALARI_PROXY_SCOPE is required")
	}
	logger := log.New(os.Stdout, "", 0)
	p := egressproxy.New(egressproxy.Config{
		Scope:        scope,
		ScopeRules:   json.RawMessage(rulesRaw),
		EngagementID: os.Getenv("VALARI_PROXY_ENGAGEMENT_ID"),
		MaxRPS:       rps,
		AllowPrivate: allowPrivate,
		Logger:       logger,
	})
	if err := p.ScopeError(); err != nil {
		log.Fatalf("VALARI_PROXY_SCOPE_RULES is invalid: %v", err)
	}
	srv := &http.Server{Addr: addr, Handler: p}
	logger.Printf("valari egress proxy listening on %s scope=%s rules=%t rps=%g allow_private=%v", addr, strings.Join(scope, ","), rulesRaw != "", rps, allowPrivate)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
