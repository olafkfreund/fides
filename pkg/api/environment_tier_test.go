package api

import (
	"encoding/json"
	"slices"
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

func TestOpenAPIEnvironmentTier(t *testing.T) {
	var doc struct {
		Components struct {
			Schemas map[string]struct {
				Properties map[string]struct {
					Enum        []string `json:"enum"`
					Description string   `json:"description"`
				} `json:"properties"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal([]byte(SwaggerJSON), &doc); err != nil {
		t.Fatal(err)
	}
	tier, ok := doc.Components.Schemas["EnvironmentFields"].Properties["tier"]
	if !ok {
		t.Fatal("EnvironmentFields has no tier property")
	}
	if want := []string{"", "production", "staging", "dev"}; !slices.Equal(tier.Enum, want) {
		t.Errorf("tier enum = %q, want %q", tier.Enum, want)
	}
	if !strings.Contains(tier.Description, "clears") {
		t.Errorf("tier description %q does not explain clearing", tier.Description)
	}
}
