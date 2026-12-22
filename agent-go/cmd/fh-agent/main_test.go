package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func testAgent() *Agent {
	return &Agent{startedAt: time.Now(), token: "test-pairing-token"}
}

func TestHealthEndpointRequiresPairing(t *testing.T) {
	a := testAgent()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Host = "127.0.0.1:8766"
	rec := httptest.NewRecorder()
	a.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without pairing token, got %d", rec.Code)
	}
}

func TestHealthEndpointWithPairing(t *testing.T) {
	a := testAgent()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Host = "127.0.0.1:8766"
	req.Header.Set("Authorization", "Bearer test-pairing-token")
	rec := httptest.NewRecorder()
	a.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["ok"] != true || body["mode"] != "read-only" {
		t.Fatalf("unexpected health response: %#v", body)
	}
}

func TestRejectsUnexpectedHost(t *testing.T) {
	a := testAgent()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Host = "attacker.example:8766"
	rec := httptest.NewRecorder()
	a.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
}

func TestStatusIsReadOnlyAndReportsDisconnectedNetwork(t *testing.T) {
	a := testAgent()
	req := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	req.Host = "localhost:8766"
	req.Header.Set("Authorization", "Bearer test-pairing-token")
	rec := httptest.NewRecorder()
	a.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var body statusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Mode != "READ_ONLY" || body.NetworkStatus != "NOT_CONNECTED" {
		t.Fatalf("unexpected status: %#v", body)
	}
}

func TestRejectsWriteMethods(t *testing.T) {
	a := testAgent()
	req := httptest.NewRequest(http.MethodPost, "/v1/status", nil)
	req.Host = "localhost:8766"
	req.Header.Set("Authorization", "Bearer test-pairing-token")
	rec := httptest.NewRecorder()
	a.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rec.Code)
	}
}

func TestAllowsOnlyFHOriginPreflight(t *testing.T) {
	a := testAgent()
	req := httptest.NewRequest(http.MethodOptions, "/v1/status", nil)
	req.Host = "127.0.0.1:8766"
	req.Header.Set("Origin", allowedOrigin)
	req.Header.Set("Access-Control-Request-Method", "GET")
	req.Header.Set("Access-Control-Request-Headers", "authorization")
	rec := httptest.NewRecorder()
	a.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != allowedOrigin {
		t.Fatalf("unexpected preflight response: %d %#v", rec.Code, rec.Header())
	}
}

func TestRejectsUntrustedOrigin(t *testing.T) {
	a := testAgent()
	req := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	req.Host = "127.0.0.1:8766"
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Authorization", "Bearer test-pairing-token")
	rec := httptest.NewRecorder()
	a.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
}
