package rewrite

import (
	"encoding/base64"
	"errors"
	"reflect"
	"testing"
)

const (
	placeholder = "iron-github-placeholder"
	realToken   = "gho_realrealreal"
)

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func newRewriter(t *testing.T, allowForeign bool) *Rewriter {
	t.Helper()
	r, err := New(placeholder, []string{"api.github.com", "GitHub.com", "uploads.github.com"}, allowForeign)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func staticToken() (string, error) { return realToken, nil }

func TestRewrite(t *testing.T) {
	tests := []struct {
		name         string
		host         string
		headers      map[string][]string
		allowForeign bool
		want         Outcome
		wantHeaders  map[string][]string
	}{
		{
			name:        "token scheme",
			host:        "api.github.com",
			headers:     map[string][]string{"Authorization": {"token " + placeholder}},
			want:        Injected,
			wantHeaders: map[string][]string{"Authorization": {"token " + realToken}},
		},
		{
			name:        "bearer scheme keeps its casing",
			host:        "api.github.com",
			headers:     map[string][]string{"Authorization": {"Bearer " + placeholder}},
			want:        Injected,
			wantHeaders: map[string][]string{"Authorization": {"Bearer " + realToken}},
		},
		{
			name:        "lower-case header name and upper-case scheme",
			host:        "api.github.com",
			headers:     map[string][]string{"authorization": {"BEARER " + placeholder}},
			want:        Injected,
			wantHeaders: map[string][]string{"authorization": {"BEARER " + realToken}},
		},
		{
			name:        "basic with placeholder as password (git)",
			host:        "github.com",
			headers:     map[string][]string{"Authorization": {"Basic " + b64("x-access-token:"+placeholder)}},
			want:        Injected,
			wantHeaders: map[string][]string{"Authorization": {"Basic " + b64("x-access-token:"+realToken)}},
		},
		{
			name:        "basic with placeholder as username",
			host:        "github.com",
			headers:     map[string][]string{"Authorization": {"Basic " + b64(placeholder+":x-oauth-basic")}},
			want:        Injected,
			wantHeaders: map[string][]string{"Authorization": {"Basic " + b64(realToken+":x-oauth-basic")}},
		},
		{
			name: "other headers are copied exactly",
			host: "api.github.com",
			headers: map[string][]string{
				"Authorization": {"token " + placeholder},
				"Accept":        {"application/json", "text/plain"},
				"x-custom":      {"iron-github-placeholder"},
				"User-Agent":    {"gh"},
			},
			want: Injected,
			wantHeaders: map[string][]string{
				"Authorization": {"token " + realToken},
				"Accept":        {"application/json", "text/plain"},
				"x-custom":      {"iron-github-placeholder"},
				"User-Agent":    {"gh"},
			},
		},
		{
			name:        "host with port",
			host:        "api.github.com:443",
			headers:     map[string][]string{"Authorization": {"token " + placeholder}},
			want:        Injected,
			wantHeaders: map[string][]string{"Authorization": {"token " + realToken}},
		},
		{
			name:        "upper-case host with trailing dot",
			host:        "API.GITHUB.COM.",
			headers:     map[string][]string{"Authorization": {"token " + placeholder}},
			want:        Injected,
			wantHeaders: map[string][]string{"Authorization": {"token " + realToken}},
		},
		{
			name:    "host not allowed is untouched even with the placeholder",
			host:    "evil.example.com",
			headers: map[string][]string{"Authorization": {"token " + placeholder}},
			want:    Passthrough,
		},
		{
			name:    "lookalike host is not allowed",
			host:    "api.github.com.evil.example.com",
			headers: map[string][]string{"Authorization": {"token " + placeholder}},
			want:    Passthrough,
		},
		{
			name:    "host not allowed ignores foreign credentials",
			host:    "example.com",
			headers: map[string][]string{"Authorization": {"Bearer ghp_abc"}},
			want:    Passthrough,
		},
		{
			name:    "no authorization header",
			host:    "api.github.com",
			headers: map[string][]string{"Accept": {"*/*"}},
			want:    Passthrough,
		},
		{
			name:    "nil headers",
			host:    "api.github.com",
			headers: nil,
			want:    Passthrough,
		},
		{
			name:    "empty authorization value",
			host:    "api.github.com",
			headers: map[string][]string{"Authorization": {""}},
			want:    Passthrough,
		},
		{
			name:    "real classic token is rejected",
			host:    "api.github.com",
			headers: map[string][]string{"Authorization": {"token ghp_abcdef"}},
			want:    Rejected,
		},
		{
			name:    "real oauth token in basic is rejected",
			host:    "github.com",
			headers: map[string][]string{"Authorization": {"Basic " + b64("x-access-token:gho_abcdef")}},
			want:    Rejected,
		},
		{
			name:    "malformed base64 is rejected",
			host:    "github.com",
			headers: map[string][]string{"Authorization": {"Basic !!!not-base64!!!"}},
			want:    Rejected,
		},
		{
			name:    "basic without a colon is rejected",
			host:    "github.com",
			headers: map[string][]string{"Authorization": {"Basic " + b64(placeholder)}},
			want:    Rejected,
		},
		{
			name:    "unknown scheme is rejected",
			host:    "github.com",
			headers: map[string][]string{"Authorization": {"Negotiate abc"}},
			want:    Rejected,
		},
		{
			name:    "bare placeholder without a scheme is rejected",
			host:    "github.com",
			headers: map[string][]string{"Authorization": {placeholder}},
			want:    Rejected,
		},
		{
			name:    "placeholder alongside a foreign credential is rejected",
			host:    "api.github.com",
			headers: map[string][]string{"Authorization": {"token " + placeholder, "token ghp_abcdef"}},
			want:    Rejected,
		},
		{
			name:         "foreign credential passes when allowed",
			host:         "api.github.com",
			headers:      map[string][]string{"Authorization": {"token ghp_abcdef"}},
			allowForeign: true,
			want:         Passthrough,
		},
		{
			name:         "multiple values with foreign allowed",
			host:         "api.github.com",
			headers:      map[string][]string{"Authorization": {"token ghp_abcdef", "token " + placeholder}},
			allowForeign: true,
			want:         Injected,
			wantHeaders:  map[string][]string{"Authorization": {"token ghp_abcdef", "token " + realToken}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newRewriter(t, tt.allowForeign)
			original := clone(tt.headers)

			got := r.Rewrite(tt.host, tt.headers, staticToken)

			if got.Outcome != tt.want {
				t.Fatalf("outcome = %v, want %v (reason %q)", got.Outcome, tt.want, got.Reason)
			}
			if !reflect.DeepEqual(got.Headers, tt.wantHeaders) {
				t.Errorf("headers = %v, want %v", got.Headers, tt.wantHeaders)
			}
			if !reflect.DeepEqual(tt.headers, original) {
				t.Errorf("input headers were mutated: %v", tt.headers)
			}
			if tt.want == Rejected && got.Reason != ReasonForeignCredential {
				t.Errorf("reason = %q", got.Reason)
			}
		})
	}
}

func TestRewriteTokenLookup(t *testing.T) {
	r := newRewriter(t, false)
	calls := 0
	failing := func() (string, error) { calls++; return "", errors.New("boom") }

	// The token is not looked up unless the placeholder is present.
	for _, h := range []map[string][]string{
		nil,
		{"Accept": {"*/*"}},
		{"Authorization": {"token ghp_abcdef"}},
	} {
		r.Rewrite("api.github.com", h, failing)
	}
	r.Rewrite("example.com", map[string][]string{"Authorization": {"token " + placeholder}}, failing)
	if calls != 0 {
		t.Fatalf("token looked up %d times without need", calls)
	}

	got := r.Rewrite("api.github.com", map[string][]string{"Authorization": {"token " + placeholder}}, failing)
	if got.Outcome != Unavailable || got.Reason != ReasonTokenUnavailable || got.Err == nil || got.Headers != nil {
		t.Fatalf("got %+v, want Unavailable", got)
	}
	if calls != 1 {
		t.Fatalf("token looked up %d times, want 1", calls)
	}

	got = r.Rewrite("api.github.com", map[string][]string{"Authorization": {"token " + placeholder}},
		func() (string, error) { return "", nil })
	if got.Outcome != Unavailable {
		t.Fatalf("empty token: got %+v, want Unavailable", got)
	}
}

func TestUses(t *testing.T) {
	tests := []struct {
		name    string
		headers map[string][]string
		secret  string
		want    bool
	}{
		{"token", map[string][]string{"authorization": {"token " + realToken}}, realToken, true},
		{"basic password", map[string][]string{"Authorization": {"Basic " + b64("x:"+realToken)}}, realToken, true},
		{"other token", map[string][]string{"Authorization": {"token other"}}, realToken, false},
		{"other header", map[string][]string{"X-Token": {"token " + realToken}}, realToken, false},
		{"empty secret", map[string][]string{"Authorization": {"token "}}, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Uses(tt.headers, tt.secret); got != tt.want {
				t.Errorf("Uses = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestNewValidation(t *testing.T) {
	for _, tt := range []struct {
		name        string
		placeholder string
		hosts       []string
	}{
		{"empty placeholder", "", []string{"github.com"}},
		{"placeholder with space", "a b", []string{"github.com"}},
		{"placeholder with colon", "a:b", []string{"github.com"}},
		{"no hosts", "p", nil},
		{"blank hosts", "p", []string{" ", ""}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := New(tt.placeholder, tt.hosts, false); err == nil {
				t.Error("expected an error")
			}
		})
	}
}

func clone(h map[string][]string) map[string][]string {
	if h == nil {
		return nil
	}
	out := make(map[string][]string, len(h))
	for k, v := range h {
		out[k] = append([]string(nil), v...)
	}
	return out
}
