package api

import (
	"testing"
	"time"
)

func TestExposureMatchingFromEnv(t *testing.T) {
	for _, tc := range []struct {
		name, enabled, interval string
		feeds, ok               bool
		every                   time.Duration
	}{
		{name: "unset", feeds: true},
		{name: "not true", enabled: "1", feeds: true},
		{name: "feeds off", enabled: "true"},
		{name: "on", enabled: "true", feeds: true, ok: true, every: time.Hour},
		{name: "interval", enabled: "true", interval: "15m", feeds: true, ok: true, every: 15 * time.Minute},
		{name: "bad interval", enabled: "true", interval: "soon", feeds: true, ok: true, every: time.Hour},
		{name: "negative interval", enabled: "true", interval: "-5m", feeds: true, ok: true, every: time.Hour},
		{name: "zero interval", enabled: "true", interval: "0s", feeds: true, ok: true, every: time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("FIDES_EXPOSURE_MATCH_ENABLED", tc.enabled)
			t.Setenv("FIDES_EXPOSURE_MATCH_INTERVAL", tc.interval)
			every, ok := ExposureMatchingFromEnv(tc.feeds)
			if ok != tc.ok || every != tc.every {
				t.Fatalf("got %v, %v; want %v, %v", every, ok, tc.every, tc.ok)
			}
		})
	}
}
