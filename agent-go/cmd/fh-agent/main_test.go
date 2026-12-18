package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHealthEndpoint(t *testing.T) {
	a := &Agent{startedAt: time.Now()}
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Host = "127.0.0.1:8766"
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
	a := &Agent{startedAt: time.Now()}
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Host = "attacker.example:8766"
	rec := httptest.NewRecorder()
	a.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
}

func TestStatusIsReadOnlyAndReportsDisconnectedNetwork(t *testing.T) {
	a := &Agent{startedAt: time.Now()}
	req := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	req.Host = "localhost:8766"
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
	a := &Agent{startedAt: time.Now()}
	req := httptest.NewRequest(http.MethodPost, "/v1/status", nil)
	req.Host = "localhost:8766"
	rec := httptest.NewRecorder()
	a.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rec.Code)
	}
}
