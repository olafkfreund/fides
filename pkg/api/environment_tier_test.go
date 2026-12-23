package api

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestValidEnvironmentTier(t *testing.T) {
	for tier, want := range map[string]bool{
		"": true, "production": true, "staging": true, "dev": true,
		"Production": false, "prod": false, "development": false, " production": false,
	} {
		if got := validEnvironmentTier(tier); got != want {
			t.Errorf("validEnvironmentTier(%q) = %v, want %v", tier, got, want)
		}
	}
}

// The request schema accepts null (D7: null keeps the stored tier); the
// response schema narrows tier to a non-null string.
func TestOpenAPIEnvironmentTier(t *testing.T) {
	type tierSchema struct {
		Type        string `json:"type"`
		Nullable    bool   `json:"nullable"`
		Enum        []any  `json:"enum"`
		Description string `json:"description"`
	}
	type object struct {
		Properties map[string]tierSchema `json:"properties"`
	}
	var doc struct {
		Components struct {
			Schemas   map[string]object `json:"schemas"`
			Responses map[string]struct {
				Content map[string]struct {
					Schema struct {
						AllOf []object `json:"allOf"`
					} `json:"schema"`
				} `json:"content"`
			} `json:"responses"`
		} `json:"components"`
	}
	if err := json.Unmarshal([]byte(SwaggerJSON), &doc); err != nil {
		t.Fatal(err)
	}
	req, ok := doc.Components.Schemas["EnvironmentFields"].Properties["tier"]
	if !ok {
		t.Fatal("EnvironmentFields has no tier property")
	}
	if want := []any{"", "production", "staging", "dev", nil}; !reflect.DeepEqual(req.Enum, want) || !req.Nullable {
		t.Errorf("request tier enum = %#v nullable = %v, want %#v and nullable", req.Enum, req.Nullable, want)
	}
	if !strings.Contains(req.Description, "clears") {
		t.Errorf("tier description %q does not explain clearing", req.Description)
	}
	allOf := doc.Components.Responses["Environment"].Content["application/json"].Schema.AllOf
	var resp tierSchema
	for _, part := range allOf {
		if s, ok := part.Properties["tier"]; ok {
			resp = s
		}
	}
	if want := []any{"", "production", "staging", "dev"}; resp.Type != "string" || resp.Nullable || !reflect.DeepEqual(resp.Enum, want) {
		t.Errorf("response tier = %+v, want a non-null string with enum %#v", resp, want)
	}
}
