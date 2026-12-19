package rewrite

import (
	"encoding/base64"
	"errors"
	"reflect"
	"testing"
)

const (
	placeholder = "__secret_github_token"
	realToken   = "gho_realrealreal"
)

var allSchemes = []Scheme{Bearer, Token, Basic}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func newRewriter(t *testing.T, schemes []Scheme, allowForeign bool) *Rewriter {
	t.Helper()
	r, err := New(placeholder, schemes, allowForeign)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func staticToken() (string, error) { return realToken, nil }

func TestRewrite(t *testing.T) {
	tests := []struct {
		name         string
		schemes      []Scheme
		headers      map[string][]string
		allowForeign bool
		want         Outcome
		wantHeaders  map[string][]string
	}{
		{
			name:        "token scheme",
			headers:     map[string][]string{"Authorization": {"token " + placeholder}},
			want:        Injected,
			wantHeaders: map[string][]string{"Authorization": {"token " + realToken}},
		},
		{
			name:        "bearer scheme keeps its casing",
			headers:     map[string][]string{"Authorization": {"Bearer " + placeholder}},
			want:        Injected,
			wantHeaders: map[string][]string{"Authorization": {"Bearer " + realToken}},
		},
		{
			name:        "lower-case header name and upper-case scheme",
			headers:     map[string][]string{"authorization": {"BEARER " + placeholder}},
			want:        Injected,
			wantHeaders: map[string][]string{"authorization": {"BEARER " + realToken}},
		},
		{
			name:        "basic with placeholder as password (git)",
			headers:     map[string][]string{"Authorization": {"Basic " + b64("x-access-token:"+placeholder)}},
			want:        Injected,
			wantHeaders: map[string][]string{"Authorization": {"Basic " + b64("x-access-token:"+realToken)}},
		},
		{
			name:        "basic with placeholder as username",
			headers:     map[string][]string{"Authorization": {"Basic " + b64(placeholder+":x-oauth-basic")}},
			want:        Injected,
			wantHeaders: map[string][]string{"Authorization": {"Basic " + b64(realToken+":x-oauth-basic")}},
		},
		{
			name:        "unpadded basic",
			headers:     map[string][]string{"Authorization": {"Basic " + base64.RawStdEncoding.EncodeToString([]byte("x:"+placeholder))}},
			want:        Injected,
			wantHeaders: map[string][]string{"Authorization": {"Basic " + b64("x:"+realToken)}},
		},
		{
			name: "other headers are copied exactly",
			headers: map[string][]string{
				"Authorization": {"token " + placeholder},
				"Accept":        {"application/json", "text/plain"},
				"x-custom":      {placeholder},
				"User-Agent":    {"gh"},
			},
			want: Injected,
			wantHeaders: map[string][]string{
				"Authorization": {"token " + realToken},
				"Accept":        {"application/json", "text/plain"},
				"x-custom":      {placeholder},
				"User-Agent":    {"gh"},
			},
		},
		{
			name:    "no authorization header",
			headers: map[string][]string{"Accept": {"*/*"}},
			want:    Passthrough,
		},
		{
			name:    "nil headers",
			headers: nil,
			want:    Passthrough,
		},
		{
			name:    "empty authorization value",
			headers: map[string][]string{"Authorization": {""}},
			want:    Passthrough,
		},
		{
			name:    "real classic token is rejected",
			headers: map[string][]string{"Authorization": {"token ghp_abcdef"}},
			want:    Rejected,
		},
		{
			name:    "real google token is rejected",
			headers: map[string][]string{"Authorization": {"Bearer ya29.real"}},
			want:    Rejected,
		},
		{
			name:    "real oauth token in basic is rejected",
			headers: map[string][]string{"Authorization": {"Basic " + b64("x-access-token:gho_abcdef")}},
			want:    Rejected,
		},
		{
			name:    "malformed base64 is rejected",
			headers: map[string][]string{"Authorization": {"Basic !!!not-base64!!!"}},
			want:    Rejected,
		},
		{
			name:    "basic without a colon is rejected",
			headers: map[string][]string{"Authorization": {"Basic " + b64(placeholder)}},
			want:    Rejected,
		},
		{
			name:    "unknown scheme is rejected",
			headers: map[string][]string{"Authorization": {"Negotiate abc"}},
			want:    Rejected,
		},
		{
			name:    "bare placeholder without a scheme is rejected",
			headers: map[string][]string{"Authorization": {placeholder}},
			want:    Rejected,
		},
		{
			name:    "placeholder with a suffix is rejected",
			headers: map[string][]string{"Authorization": {"Bearer " + placeholder + "x"}},
			want:    Rejected,
		},
		{
			name:    "placeholder alongside a foreign credential is rejected",
			headers: map[string][]string{"Authorization": {"token " + placeholder, "token ghp_abcdef"}},
			want:    Rejected,
		},
		{
			name:         "foreign credential passes when allowed",
			headers:      map[string][]string{"Authorization": {"token ghp_abcdef"}},
			allowForeign: true,
			want:         Passthrough,
		},
		{
			name:         "multiple values with foreign allowed",
			headers:      map[string][]string{"Authorization": {"token ghp_abcdef", "token " + placeholder}},
			allowForeign: true,
			want:         Injected,
			wantHeaders:  map[string][]string{"Authorization": {"token ghp_abcdef", "token " + realToken}},
		},

		// Schemes a provider does not accept.
		{
			name:        "bearer only: bearer is swapped",
			schemes:     []Scheme{Bearer},
			headers:     map[string][]string{"Authorization": {"Bearer " + placeholder}},
			want:        Injected,
			wantHeaders: map[string][]string{"Authorization": {"Bearer " + realToken}},
		},
		{
			name:    "bearer only: the placeholder in basic is foreign",
			schemes: []Scheme{Bearer},
			headers: map[string][]string{"Authorization": {"Basic " + b64("x:"+placeholder)}},
			want:    Rejected,
		},
		{
			name:    "bearer only: the placeholder in token is foreign",
			schemes: []Scheme{Bearer},
			headers: map[string][]string{"Authorization": {"token " + placeholder}},
			want:    Rejected,
		},
		{
			name:         "bearer only, foreign allowed: the placeholder in basic passes untouched",
			schemes:      []Scheme{Bearer},
			headers:      map[string][]string{"Authorization": {"Basic " + b64("x:"+placeholder)}},
			allowForeign: true,
			want:         Passthrough,
		},
		{
			name:    "basic only: bearer is foreign",
			schemes: []Scheme{Basic},
			headers: map[string][]string{"Authorization": {"Bearer " + placeholder}},
			want:    Rejected,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			schemes := tt.schemes
			if schemes == nil {
				schemes = allSchemes
			}
			r := newRewriter(t, schemes, tt.allowForeign)
			original := clone(tt.headers)

			got := r.Rewrite(tt.headers, staticToken)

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
	r := newRewriter(t, allSchemes, false)
	calls := 0
	failing := func() (string, error) { calls++; return "", errors.New("boom") }

	// The token is not looked up unless the placeholder is present.
	for _, h := range []map[string][]string{
		nil,
		{"Accept": {"*/*"}},
		{"Authorization": {"token ghp_abcdef"}},
	} {
		r.Rewrite(h, failing)
	}
	if calls != 0 {
		t.Fatalf("token looked up %d times without need", calls)
	}

	got := r.Rewrite(map[string][]string{"Authorization": {"token " + placeholder}}, failing)
	if got.Outcome != Unavailable || got.Reason != ReasonTokenUnavailable || got.Err == nil || got.Headers != nil {
		t.Fatalf("got %+v, want Unavailable", got)
	}
	if calls != 1 {
		t.Fatalf("token looked up %d times, want 1", calls)
	}

	got = r.Rewrite(map[string][]string{"Authorization": {"token " + placeholder}},
		func() (string, error) { return "", nil })
	if got.Outcome != Unavailable {
		t.Fatalf("empty token: got %+v, want Unavailable", got)
	}
}

func TestUses(t *testing.T) {
	tests := []struct {
		name    string
		schemes []Scheme
		headers map[string][]string
		secret  string
		want    bool
	}{
		{"token", allSchemes, map[string][]string{"authorization": {"token " + realToken}}, realToken, true},
		{"bearer", allSchemes, map[string][]string{"Authorization": {"Bearer " + realToken}}, realToken, true},
		{"basic password", allSchemes, map[string][]string{"Authorization": {"Basic " + b64("x:"+realToken)}}, realToken, true},
		{"other token", allSchemes, map[string][]string{"Authorization": {"token other"}}, realToken, false},
		{"other header", allSchemes, map[string][]string{"X-Token": {"token " + realToken}}, realToken, false},
		{"empty secret", allSchemes, map[string][]string{"Authorization": {"token "}}, "", false},
		{"scheme not accepted", []Scheme{Bearer}, map[string][]string{"Authorization": {"token " + realToken}}, realToken, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := newRewriter(t, tt.schemes, false).Uses(tt.headers, tt.secret); got != tt.want {
				t.Errorf("Uses = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestNewValidation(t *testing.T) {
	for _, tt := range []struct {
		name        string
		placeholder string
		schemes     []Scheme
	}{
		{"empty placeholder", "", allSchemes},
		{"placeholder with space", "a b", allSchemes},
		{"placeholder with colon", "a:b", allSchemes},
		{"placeholder with newline", "a\nb", allSchemes},
		{"non-ASCII placeholder", "plätzhalter", allSchemes},
		{"no schemes", "p", nil},
		{"unknown scheme", "p", []Scheme{"digest"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := New(tt.placeholder, tt.schemes, false); err == nil {
				t.Error("expected an error")
			}
		})
	}
}

func TestParseScheme(t *testing.T) {
	for in, want := range map[string]Scheme{"bearer": Bearer, "Bearer": Bearer, " TOKEN ": Token, "basic": Basic} {
		if got, err := ParseScheme(in); err != nil || got != want {
			t.Errorf("ParseScheme(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := ParseScheme("digest"); err == nil {
		t.Error("expected an error")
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
