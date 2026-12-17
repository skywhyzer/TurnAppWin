package main

import (
	"strings"
	"testing"
)

func TestEngineVersionLine(t *testing.T) {
	previous := version
	defer func() { version = previous }()
	version = "0.4.0-desktop.1"
	if got := engineVersionLine(); got != "ENGINE_VERSION|0.4.0-desktop.1" {
		t.Fatalf("engineVersionLine = %q", got)
	}
	version = "dev"
	if got := engineVersionLine(); got != "ENGINE_VERSION|dev" {
		t.Fatalf("engineVersionLine(dev) = %q", got)
	}
}

func TestSanitizeEngineMessage(t *testing.T) {
	got := sanitizeEngineMessage("first line\nsecond|part")
	if strings.ContainsAny(got, "\n\r|") {
		t.Fatalf("sanitizeEngineMessage оставил перевод строки или '|': %q", got)
	}
	if !strings.Contains(got, "first line second") {
		t.Fatalf("sanitizeEngineMessage потерял текст: %q", got)
	}
	long := sanitizeEngineMessage(strings.Repeat("x", 300))
	if len(long) > 180 {
		t.Fatalf("sanitizeEngineMessage не обрезал длинный текст: len=%d", len(long))
	}
}

func TestEngineDNSBypassTargets(t *testing.T) {
	cases := []struct {
		name        string
		goDNS       string
		dnsFallback string
		want        []string
	}{
		{
			name:  "custom ip",
			goDNS: "custom:192.0.2.53",
			want:  []string{"192.0.2.53"},
		},
		{
			name:  "doh with ip host",
			goDNS: "doh:https://192.0.2.60/dns-query",
			want:  []string{"192.0.2.60"},
		},
		{
			name:        "fallback list",
			goDNS:       "yandex",
			dnsFallback: "198.51.100.53, 203.0.113.53:53",
			want:        []string{"198.51.100.53", "203.0.113.53"},
		},
		{
			name:        "operator without fallback",
			goDNS:       "operator",
			dnsFallback: "",
			want:        nil,
		},
		{
			name:        "filters ipv6 and loopback",
			goDNS:       "custom:2001:db8::53",
			dnsFallback: "127.0.0.1, ::1",
			want:        nil,
		},
		{
			name:  "bare ip",
			goDNS: "192.0.2.70",
			want:  []string{"192.0.2.70"},
		},
	}
	for _, tc := range cases {
		got := engineDNSBypassTargets(tc.goDNS, tc.dnsFallback)
		if strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Errorf("%s: engineDNSBypassTargets(%q, %q) = %v, want %v", tc.name, tc.goDNS, tc.dnsFallback, got, tc.want)
		}
	}
}
