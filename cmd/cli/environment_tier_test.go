package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestEnvTierCommands(t *testing.T) {
	const id = "8f8a2f4e-6b7a-4c1e-9a55-2f7c1d0e9b11"
	tests := []struct {
		name         string
		run          func(CLIConfig)
		method, path string
		payload      map[string]any
	}{
		{"create --tier", func(c CLIConfig) { handleEnvCreate(c, []string{"--name", "n", "--tier", "dev"}) },
			"POST", "/api/v1/environments", map[string]any{"name": "n", "type": "k8s", "description": "", "tier": "dev"}},
		{"set-tier", func(c CLIConfig) { handleEnvSetTier(c, []string{"--env", id, "--tier", "production"}) },
			"PATCH", "/api/v1/environments/" + id, map[string]any{"tier": "production"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			called := false
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				called = true
				if r.Method != tt.method || r.URL.Path != tt.path {
					t.Errorf("request = %s %s, want %s %s", r.Method, r.URL.Path, tt.method, tt.path)
				}
				var got map[string]any
				if err := json.NewDecoder(r.Body).Decode(&got); err != nil || !reflect.DeepEqual(got, tt.payload) {
					t.Errorf("payload = %v, %v, want %v", got, err, tt.payload)
				}
				fmt.Fprint(w, `{"id":"`+id+`"}`)
			}))
			defer server.Close()
			tt.run(CLIConfig{ServerURL: server.URL, Token: "token"})
			if !called {
				t.Fatal("no request reached the server")
			}
		})
	}
}
