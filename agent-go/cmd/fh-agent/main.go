//go:build windows

package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"runtime"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/fakhrerddine/FH-Network/agent-go/internal/identity"
)

const (
	agentHost       = "127.0.0.1"
	agentPort       = "8766"
	agentVersion    = "0.3.0"
	apiVersion      = "1.0"
	agentID         = "fh-go-agent"
	agentDisplayName = "FH Go Local Agent"
	allowedOrigin   = "https://fakhrerddine.github.io"
	identityFile    = "go-agent-identity.fhid"
	maxHeaderBytes  = 16 * 1024
)

type statusResponse struct {
	OK             bool     `json:"ok"`
	Agent          string   `json:"agent"`
	DisplayName    string   `json:"display_name"`
	Version        string   `json:"version"`
	APIVersion     string   `json:"api_version"`
	State          string   `json:"state"`
	Role           string   `json:"role"`
	OS             string   `json:"os"`
	Architecture   string   `json:"architecture"`
	NodeID         string   `json:"node_id"`
	PublicKey      string   `json:"public_key"`
	IdentitySource string   `json:"identity_source"`
	NetworkStatus  string   `json:"network_status"`
	ListenAddress  string   `json:"listen_address"`
	Capabilities   []string `json:"capabilities"`
}

type agent struct {
	identity *identity.Identity
	token    string
}

func identityPath() (string, error) {
	base := os.Getenv("LOCALAPPDATA")
	if strings.TrimSpace(base) == "" {
		return "", errors.New("LOCALAPPDATA is not set; refusing to store the identity in an uncertain location")
	}
	dir := filepath.Join(base, "FHNetwork", "GoAgent")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", fmt.Errorf("create identity directory: %w", err)
	}
	return filepath.Join(dir, identityFile), nil
}

func loadOrCreateIdentity(path string) (*identity.Identity, string, error) {
	if _, err := os.Stat(path); err == nil {
		id, loadErr := identity.LoadIdentity(path)
		if loadErr != nil {
			return nil, "", fmt.Errorf("existing identity cannot be loaded; refusing to replace it: %w", loadErr)
		}
		return id, "loaded", nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, "", fmt.Errorf("inspect identity file: %w", err)
	}

	id, err := identity.Generate()
	if err != nil {
		return nil, "", fmt.Errorf("generate Ed25519 identity: %w", err)
	}
	if err := identity.SaveIdentity(path, id); err != nil {
		// Another local process may have created the identity after our Stat.
		if existing, loadErr := identity.LoadIdentity(path); loadErr == nil {
			return existing, "loaded-after-create-race", nil
		}
		return nil, "", fmt.Errorf("persist new identity with Windows DPAPI: %w", err)
	}
	return id, "created", nil
}

func newPairingToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate pairing token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func (a *agent) authorized(r *http.Request) bool {
	provided := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if provided == "" || provided == r.Header.Get("Authorization") {
		return false
	}
	if len(provided) != len(a.token) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(a.token)) == 1
}

func (a *agent) writeJSON(w http.ResponseWriter, code int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(value)
}

func (a *agent) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != allowedOrigin {
			a.writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "origin not allowed"})
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", allowedOrigin)
		w.Header().Set("Vary", "Origin")
		w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
		w.Header().Set("Access-Control-Allow-Private-Network", "true")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *agent) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			a.writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
			return
		}
		a.writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "agent": agentID, "display_name": agentDisplayName, "version": agentVersion, "api_version": apiVersion,
		})
	})
	mux.HandleFunc("/v1/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			a.writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
			return
		}
		if !a.authorized(r) {
			a.writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "pairing token missing or incorrect"})
			return
		}
		a.writeJSON(w, http.StatusOK, statusResponse{
			OK: true, Agent: agentID, DisplayName: agentDisplayName, Version: agentVersion,
			APIVersion: apiVersion, State: "RUNNING", Role: "peer",
			OS: runtime.GOOS, Architecture: runtime.GOARCH,
			NodeID: a.identity.NodeID(),
			PublicKey: hex.EncodeToString(a.identity.PublicKey()),
			IdentitySource: "windows-dpapi",
			NetworkStatus: "NOT_CONNECTED",
			ListenAddress: net.JoinHostPort(agentHost, agentPort),
			Capabilities: []string{"status.read", "identity.ed25519", "identity.dpapi"},
		})
	})
	return a.cors(mux)
}

func run() error {
	path, err := identityPath()
	if err != nil {
		return err
	}
	id, source, err := loadOrCreateIdentity(path)
	if err != nil {
		return err
	}
	token, err := newPairingToken()
	if err != nil {
		return err
	}

	listener, err := net.Listen("tcp4", net.JoinHostPort(agentHost, agentPort))
	if err != nil {
		return fmt.Errorf("listen on %s:%s: %w", agentHost, agentPort, err)
	}
	defer listener.Close()

	a := &agent{identity: id, token: token}
	server := &http.Server{
		Handler:           a.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    maxHeaderBytes,
	}

	log.Println("FH Go Local Agent", agentVersion)
	log.Println("Listening only on", listener.Addr().String())
	log.Println("Identity NodeID:", id.NodeID())
	log.Println("Identity:", source, "(Windows DPAPI protected)")
	log.Println("Network status: NOT_CONNECTED")
	log.Println("Pairing token (keep private; valid only until this process exits):")
	log.Println(token)
	log.Println("No remote command execution or file operations are exposed.")

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	defer signal.Stop(stop)
	go func() {
		<-stop
		_ = server.Close()
	}()

	err = server.Serve(listener)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
