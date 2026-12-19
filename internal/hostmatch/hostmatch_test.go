package hostmatch

import (
	"strings"
	"testing"
)

func mustParse(t *testing.T, s string) Pattern {
	t.Helper()
	p, err := Parse(s)
	if err != nil {
		t.Fatalf("Parse(%q): %v", s, err)
	}
	return p
}

func TestParse(t *testing.T) {
	for in, want := range map[string]string{
		"api.github.com":     "api.github.com",
		"  API.GitHub.COM. ": "api.github.com",
		"*.googleapis.com":   "*.googleapis.com",
		"*.GoogleAPIs.com.":  "*.googleapis.com",
		"127.0.0.1":          "127.0.0.1",
		"my_host.internal":   "my_host.internal",
		"*.co.uk":            "*.co.uk",
	} {
		if got := mustParse(t, in).String(); got != want {
			t.Errorf("Parse(%q) = %q, want %q", in, got, want)
		}
	}

	for _, in := range []string{
		"", " ", ".",
		"*",               // everything
		"*.com",           // a whole TLD
		"api.*.com",       // inner wildcard
		"*api.github.com", // not a label wildcard
		"**.github.com",
		"api-?.github.com",
		"[a-z].github.com",
		"api.github.com:443",
		"[::1]",
		"::1",
		"api..github.com",
		"api.github.com/path",
		"api github.com",
		"bücher.example",
		"api.g\u0130thub.com",
		"%.example.com",
	} {
		if p, err := Parse(in); err == nil {
			t.Errorf("Parse(%q) = %v, want an error", in, p)
		}
	}
}

func TestMatch(t *testing.T) {
	tests := []struct {
		pattern, host string
		want          bool
	}{
		{"api.github.com", "api.github.com", true},
		{"api.github.com", "API.GITHUB.COM", true},
		{"api.github.com", "api.github.com:443", true},
		{"api.github.com", "api.github.com.", true},
		{"api.github.com", "API.GITHUB.COM.:8443", true},
		{"api.github.com", "github.com", false},
		{"api.github.com", "x.api.github.com", false},
		{"api.github.com", "api.github.com.evil.example", false},
		{"github.com", "api.github.com", false},

		// Wildcards match any depth and the apex, as in iron-proxy.
		{"*.googleapis.com", "storage.googleapis.com", true},
		{"*.googleapis.com", "a.b.c.googleapis.com", true},
		{"*.googleapis.com", "googleapis.com", true},
		{"*.googleapis.com", "OAUTH2.GoogleAPIs.com:443", true},
		{"*.googleapis.com", "notgoogleapis.com", false},
		{"*.googleapis.com", "googleapis.com.evil.example", false},
		{"*.googleapis.com", "googleapis.co", false},

		// Hosts that are not canonical ASCII never match.
		{"api.github.com", "api.g\u0130thub.com", false},
		{"*.github.com", "api.g\u0130thub.com", false},
		{"*.example.com", "::1%x.example.com", false},
		{"*.example.com", "[fe80::1%25x.example.com]:443", false},
		{"api.github.com", "", false},
		{"127.0.0.1", "127.0.0.1:8080", true},
	}
	for _, tt := range tests {
		if got := mustParse(t, tt.pattern).Match(tt.host); got != tt.want {
			t.Errorf("%s.Match(%q) = %v, want %v", tt.pattern, tt.host, got, tt.want)
		}
	}
}

// TestMatchAgreesWithIronProxy runs the "*." and exact cases of iron-proxy's
// TestMatchGlob (internal/hostmatch/hostmatch_test.go at 5ac773f), so that a
// provider's hosts mean what the same pattern means in iron-proxy's rules.
func TestMatchAgreesWithIronProxy(t *testing.T) {
	for _, tt := range []struct {
		pattern, name string
		want          bool
	}{
		{"*.example.com", "foo.example.com", true},
		{"*.example.com", "FOO.EXAMPLE.COM", true},
		{"*.EXAMPLE.COM", "foo.example.com", true},
		{"*.example.com", "bar.baz.example.com", true},
		{"*.example.com", "example.com", true},
		{"*.example.com", "EXAMPLE.COM", true},
		{"*.example.com", "notexample.com", false},
		{"exact.example.com", "exact.example.com", true},
		{"exact.example.com", "EXACT.EXAMPLE.COM", true},
		{"exact.example.com", "other.example.com", false},
		{"api.github.com", "api.g\u0130thub.com", false},
		{"*.github.com", "api.g\u0130thub.com", false},
	} {
		if got := mustParse(t, tt.pattern).Match(tt.name); got != tt.want {
			t.Errorf("%s.Match(%q) = %v, iron-proxy says %v", tt.pattern, tt.name, got, tt.want)
		}
	}
}

func TestOverlaps(t *testing.T) {
	tests := []struct {
		a, b string
		want bool
	}{
		{"api.github.com", "api.github.com", true},
		{"api.github.com", "github.com", false},
		{"*.github.com", "api.github.com", true},
		{"api.github.com", "*.github.com", true},
		{"*.github.com", "github.com", true},
		{"*.googleapis.com", "*.storage.googleapis.com", true},
		{"*.storage.googleapis.com", "*.googleapis.com", true},
		{"*.googleapis.com", "*.googleapis.com", true},
		{"*.googleapis.com", "*.github.com", false},
		{"*.github.com", "notgithub.com", false},
		{"*.hub.com", "*.github.com", false},
	}
	for _, tt := range tests {
		if got := Overlaps(mustParse(t, tt.a), mustParse(t, tt.b)); got != tt.want {
			t.Errorf("Overlaps(%s, %s) = %v, want %v", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestExample(t *testing.T) {
	for in, want := range map[string]string{"api.github.com": "api.github.com", "*.googleapis.com": "googleapis.com"} {
		p := mustParse(t, in)
		if p.Example() != want || !p.Match(p.Example()) {
			t.Errorf("%s.Example() = %q, want %q and a match", in, p.Example(), want)
		}
	}
}

func TestMatchPath(t *testing.T) {
	tests := []struct {
		pattern, path string
		want          bool
	}{
		{"/token", "/token", true},
		{"/token", "/token/", false},
		{"/token", "/tokens", false},
		{"/token", "/v1/token", false},
		{"/token", "/", false},
		{"/v1/*", "/v1", true},
		{"/v1/*", "/v1/models", true},
		{"/v1/*", "/v1/a/b", true},
		{"/v1/*", "/v2/models", false},
		{"/v1/*", "/v1x", false},
		{"/computeMetadata/v1/instance/service-accounts/*/token", "/computeMetadata/v1/instance/service-accounts/default/token", true},
		{"/computeMetadata/v1/instance/service-accounts/*/token", "/computeMetadata/v1/instance/service-accounts/a/b/token", false},
	}
	for _, tt := range tests {
		if got := MatchPath(tt.pattern, tt.path); got != tt.want {
			t.Errorf("MatchPath(%q, %q) = %v, want %v", tt.pattern, tt.path, got, tt.want)
		}
	}
}

func TestValidatePath(t *testing.T) {
	for _, ok := range []string{"/token", "/v1/*", "/a/*/b", "/"} {
		if err := ValidatePath(ok); err != nil {
			t.Errorf("ValidatePath(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"", "token", "*/token", "/[a"} {
		if err := ValidatePath(bad); err == nil {
			t.Errorf("ValidatePath(%q) = nil, want an error", bad)
		}
	}
	if !IsLiteralPath("/token") || IsLiteralPath("/v1/*") || IsLiteralPath("/a?") {
		t.Error("IsLiteralPath")
	}
}

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"API.GitHub.com:443": "api.github.com",
		"[::1]:8080":         "::1",
		"example.com.":       "example.com",
	} {
		if got, ok := Normalize(in); !ok || got != want {
			t.Errorf("Normalize(%q) = %q, %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "bücher.example", "fe80::1%eth0"} {
		if got, ok := Normalize(in); ok {
			t.Errorf("Normalize(%q) = %q, want not ok", in, got)
		}
	}
	if strings.ToLower("\u0130") == ASCIILower("\u0130") {
		t.Error("ASCIILower must not fold Unicode")
	}
}
