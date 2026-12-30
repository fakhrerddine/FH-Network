//go:build windows

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"

	"github.com/fakhrerddine/FH-Network/agent-go/internal/identity"
	"testing"
)

func TestLoadOrCreateIdentityPersistsNodeID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "go-agent-identity.fhid")

	first, source, err := loadOrCreateIdentity(path)
	if err != nil {
		t.Fatalf("first identity load/create failed: %v", err)
	}
	if source != "created" {
		t.Fatalf("expected created source, got %q", source)
	}

	second, source, err := loadOrCreateIdentity(path)
	if err != nil {
		t.Fatalf("second identity load failed: %v", err)
	}
	if source != "loaded" {
		t.Fatalf("expected loaded source, got %q", source)
	}
	if first.NodeID() != second.NodeID() {
		t.Fatal("NodeID changed between agent starts")
	}
}

func TestLoadOrCreateIdentityDoesNotReplaceCorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "corrupt.fhid")
	if err := os.WriteFile(path, []byte("not-an-identity"), 0600); err != nil {
		t.Fatal(err)
	}

	if _, _, err := loadOrCreateIdentity(path); err == nil {
		t.Fatal("corrupt identity must fail closed instead of being replaced")
	}
}

func TestStatusRequiresPairingToken(t *testing.T) {
	id, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	a := &agent{identity: id, token: "test-token"}
	handler := a.routes()

	request := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	request.Header.Set("Origin", allowedOrigin)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if response.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", response.Code)
	}

	request = httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	request.Header.Set("Origin", allowedOrigin)
	request.Header.Set("Authorization", "Bearer test-token")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("expected 200 with token, got %d: %s", response.Code, response.Body.String())
	}
}

func TestAgentRejectsUnapprovedOrigin(t *testing.T) {
	id, err := generateTestIdentity()
	if err != nil {
		t.Fatal(err)
	}
	a := &agent{identity: id, token: "test-token"}

	request := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	request.Header.Set("Origin", "https://example.com")
	response := httptest.NewRecorder()
	a.routes().ServeHTTP(response, request)

	if response.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unapproved origin, got %d", response.Code)
	}
}
