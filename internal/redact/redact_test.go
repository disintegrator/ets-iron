package redact

import (
	"strings"
	"testing"
)

func TestTextPatterns(t *testing.T) {
	secrets := []string{
		"gho_abc123", "ghp_DEF456", "ghs_x", "ghu_y", "ghr_z", "github_pat_11AA_bb",
		"ya29.a0AfB_byC-1234567890abcdef",
		"1//0gLongRefreshToken-abc_def",
		"eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl",
	}
	in := "saw " + strings.Join(secrets, " and ") + " near ghost_town"
	got := Text(in)
	for _, s := range secrets {
		if strings.Contains(got, s) {
			t.Errorf("%q leaked in %q", s, got)
		}
	}
	if !strings.Contains(got, "ghost_town") {
		t.Errorf("over-redacted: %q", got)
	}
}

func TestTextAuthorizationValues(t *testing.T) {
	got := Text("> Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123\n> Authorization: Basic eC1hY2Nlc3MtdG9rZW46c2VjcmV0")
	if strings.Contains(got, "abcdefghijklmnopqrstuvwxyz0123") || strings.Contains(got, "eC1hY2Nlc3MtdG9rZW46c2VjcmV0") {
		t.Errorf("credential leaked: %q", got)
	}
	if !strings.Contains(got, "Bearer "+Marker) {
		t.Errorf("scheme lost: %q", got)
	}
	// Ordinary words after a scheme name survive.
	for _, s := range []string{"Bearer authentication failed", "basic auth is off", "token expired"} {
		if Text(s) != s {
			t.Errorf("Text(%q) = %q", s, Text(s))
		}
	}
}

func TestTextKnownSecrets(t *testing.T) {
	got := Text("the token is opaque-value-123 (opaque-value-123)", "opaque-value-123", "", "short")
	if strings.Contains(got, "opaque-value-123") {
		t.Errorf("known secret leaked: %q", got)
	}
	if strings.Count(got, Marker) != 2 {
		t.Errorf("got %q", got)
	}
	// Very short "secrets" are not used, or they would blank out words.
	if got := Text("a short note", "short"); got != "a short note" {
		t.Errorf("got %q", got)
	}
}

func TestTruncate(t *testing.T) {
	if got := Truncate("hello", 10); got != "hello" {
		t.Errorf("got %q", got)
	}
	if got := Truncate("hello world", 5); got != "hello…" {
		t.Errorf("got %q", got)
	}
	// Never splits a multi-byte rune.
	if got := Truncate("héllo", 2); got != "h…" {
		t.Errorf("got %q", got)
	}
}
