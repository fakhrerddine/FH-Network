package main

import (
	"encoding/json"
	"log"
	"net"
	"net/http"
	"runtime"
	"time"
)

const (
	agentName    = "fh-go-agent"
	agentVersion = "0.1.0"
	listenAddr   = "127.0.0.1:8766"
)

type Agent struct {
	startedAt time.Time
}

type statusResponse struct {
	Agent         string   `json:"agent"`
	Version       string   `json:"version"`
	State         string   `json:"state"`
	Mode          string   `json:"mode"`
	Role           string   `json:"role"`
	OS             string   `json:"os"`
	Architecture   string   `json:"architecture"`
	StartedAt      string   `json:"started_at"`
	UptimeSeconds  int64    `json:"uptime_seconds"`
	Capabilities   []string `json:"capabilities"`
	NetworkStatus  string   `json:"network_status"`
}

func writeJSON(w http.ResponseWriter, code int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(value)
}

func (a *Agent) routes() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "agent": agentName, "version": agentVersion, "mode": "read-only",
		})
	})

	mux.HandleFunc("/v1/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		writeJSON(w, http.StatusOK, statusResponse{
			Agent: agentName, Version: agentVersion, State: "RUNNING",
			Mode: "READ_ONLY", Role: "LOCAL_NODE",
			OS: runtime.GOOS, Architecture: runtime.GOARCH,
			StartedAt: a.startedAt.UTC().Format(time.RFC3339),
			UptimeSeconds: int64(time.Since(a.startedAt).Seconds()),
			Capabilities: []string{"health", "runtime_status"},
			NetworkStatus: "NOT_CONNECTED",
		})
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Reject unexpected Host headers to reduce DNS-rebinding exposure.
		if r.Host != "localhost:8766" && r.Host != "127.0.0.1:8766" {
			http.Error(w, "invalid host", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func main() {
	ln, err := net.Listen("tcp4", listenAddr)
	if err != nil {
		log.Fatalf("FH Go Agent could not listen on %s: %v", listenAddr, err)
	}
	agent := &Agent{startedAt: time.Now()}
	server := &http.Server{
		Handler:           agent.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	log.Printf("%s %s listening on http://%s (loopback only; read-only)", agentName, agentVersion, listenAddr)
	if err := server.Serve(ln); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
