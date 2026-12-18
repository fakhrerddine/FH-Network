package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"
)

const (
	agentName    = "fh-go-agent"
	agentVersion = "0.2.0"
	listenAddr   = "127.0.0.1:8766"
	allowedOrigin = "https://fakhrerddine.github.io"
)

type Agent struct {
	startedAt time.Time
	token     string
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

func newPairingToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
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

		origin := r.Header.Get("Origin")
		if origin != "" && origin != allowedOrigin {
			http.Error(w, "origin not allowed", http.StatusForbidden)
			return
		}
		if origin == allowedOrigin {
			w.Header().Set("Access-Control-Allow-Origin", allowedOrigin)
			w.Header().Set("Vary", "Origin")
			if r.Method == http.MethodOptions {
				if r.Header.Get("Access-Control-Request-Method") != http.MethodGet {
					http.Error(w, "preflight method not allowed", http.StatusForbidden)
					return
				}
				requestedHeaders := strings.ToLower(r.Header.Get("Access-Control-Request-Headers"))
				if requestedHeaders != "" && requestedHeaders != "authorization" {
					http.Error(w, "preflight headers not allowed", http.StatusForbidden)
					return
				}
				w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Authorization")
				w.Header().Set("Access-Control-Max-Age", "300")
				w.WriteHeader(http.StatusNoContent)
				return
			}
		} else if r.Method == http.MethodOptions {
			http.Error(w, "origin required", http.StatusForbidden)
			return
		}

		if r.URL.Path == "/healthz" || r.URL.Path == "/v1/status" {
			provided := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if provided == "" || subtle.ConstantTimeCompare([]byte(provided), []byte(a.token)) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "pairing_required"})
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

func main() {
	token, err := newPairingToken()
	if err != nil {
		log.Fatalf("FH Go Agent could not create a pairing token: %v", err)
	}
	agent := &Agent{startedAt: time.Now(), token: token}
	ln, err := net.Listen("tcp4", listenAddr)
	if err != nil {
		log.Fatalf("FH Go Agent could not listen on %s: %v", listenAddr, err)
	}
	log.Printf("%s %s listening on http://%s (loopback only; read-only)", agentName, agentVersion, listenAddr)
	log.Printf("LOCAL PAIRING TOKEN (keep private; do not share): %s", token)
	server := &http.Server{
		Handler:           agent.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	if err := server.Serve(ln); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
	_ = os.Stdout.Sync()
}
