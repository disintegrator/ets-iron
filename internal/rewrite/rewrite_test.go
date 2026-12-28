package rewrite

import (
	"encoding/base64"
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
	r, err := New(placeholder, []string{Authorization}, schemes, allowForeign)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

type outcome string

const (
	Passthrough outcome = "passthrough"
	Injected    outcome = "injected"
	Rejected    outcome = "rejected"
)

// rewrite does with one rewriter what the server does with all of a host's.
func rewrite(r *Rewriter, headers map[string][]string) (outcome, map[string][]string) {
	rws := []*Rewriter{r}
	used, foreign := Inspect(headers, rws)
	switch {
	case foreign != nil:
		return Rejected, nil
	case len(used) == 0:
		return Passthrough, nil
	}
	return Injected, Swap(headers, rws, map[*Rewriter]string{r: realToken})
}

func TestRewrite(t *testing.T) {
	tests := []struct {
		name         string
		schemes      []Scheme
		headers      map[string][]string
		allowForeign bool
		want         outcome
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

			got, headers := rewrite(r, tt.headers)
			if got != tt.want {
				t.Fatalf("outcome = %v, want %v", got, tt.want)
			}
			if !reflect.DeepEqual(headers, tt.wantHeaders) {
				t.Errorf("headers = %v, want %v", headers, tt.wantHeaders)
			}
			if !reflect.DeepEqual(tt.headers, original) {
				t.Errorf("input headers were mutated: %v", tt.headers)
			}
		})
	}
}

func TestOtherHeaders(t *testing.T) {
	r, err := New("ph", []string{"x-api-key"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		headers map[string][]string
		want    outcome
		swapped map[string][]string
	}{
		"the whole value is swapped": {map[string][]string{"X-Api-Key": {"ph"}, "A": {"b"}}, Injected, map[string][]string{"X-Api-Key": {realToken}, "A": {"b"}}},
		"a real key is foreign":      {map[string][]string{"X-Api-Key": {"sk-real"}}, Rejected, nil},
		"schemes do not apply":       {map[string][]string{"X-Api-Key": {"Bearer ph"}}, Rejected, nil},
		// Authorization is guarded although the provider does not use it.
		"placeholder in Authorization":     {map[string][]string{"Authorization": {"Bearer ph"}}, Rejected, nil},
		"real credential in Authorization": {map[string][]string{"X-Api-Key": {"ph"}, "Authorization": {"Bearer real"}}, Rejected, nil},
		"headers nobody guards":            {map[string][]string{"X-Other": {"ph"}}, Passthrough, nil},
	} {
		t.Run(name, func(t *testing.T) {
			got, headers := rewrite(r, tt.headers)
			if got != tt.want || !reflect.DeepEqual(headers, tt.swapped) {
				t.Errorf("got %v %v, want %v %v", got, headers, tt.want, tt.swapped)
			}
		})
	}
	if !r.Uses(map[string][]string{"x-api-key": {realToken}}, realToken) {
		t.Error("Uses does not see the token in x-api-key")
	}
}

func TestSeveralRewriters(t *testing.T) {
	mk := func(ph, header string, allowForeign bool) *Rewriter {
		r, err := New(ph, []string{header}, []Scheme{Bearer}, allowForeign)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	first, second := mk("same", Authorization, false), mk("same", Authorization, false)
	other, key := mk("other", Authorization, false), mk("key", "x-api-key", false)
	all := []*Rewriter{first, second, other, key}

	used, foreign := Inspect(map[string][]string{"Authorization": {"Bearer same"}}, all)
	if foreign != nil || len(used) != 1 || used[0] != first {
		t.Errorf("shared placeholder: used %v, foreign %v; want the first", used, foreign)
	}

	// Two providers in one request, each with its own token.
	h := map[string][]string{"Authorization": {"Bearer other"}, "X-Api-Key": {"key"}}
	if used, foreign = Inspect(h, all); foreign != nil || len(used) != 2 {
		t.Fatalf("two placeholders: used %v, foreign %v", used, foreign)
	}
	got := Swap(h, all, map[*Rewriter]string{other: "T1", key: "T2"})
	if want := map[string][]string{"Authorization": {"Bearer T1"}, "X-Api-Key": {"T2"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("Swap = %v", got)
	}

	// One provider that tolerates foreign credentials does not speak for another.
	real := map[string][]string{"Authorization": {"Bearer real"}}
	if _, foreign = Inspect(real, []*Rewriter{mk("a", Authorization, true), other}); foreign != other {
		t.Errorf("foreign = %v", foreign)
	}
	if _, foreign = Inspect(real, []*Rewriter{mk("a", Authorization, true)}); foreign != nil {
		t.Errorf("foreign = %v, want it tolerated", foreign)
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
			if _, err := New(tt.placeholder, []string{Authorization}, tt.schemes, false); err == nil {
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

func TestValidateHeader(t *testing.T) {
	for _, ok := range []string{"Authorization", "x-api-key", "PRIVATE-TOKEN"} {
		if err := ValidateHeader(ok); err != nil {
			t.Error(err)
		}
	}
	for _, bad := range []string{"", "x key", "x:key", "Host", "proxy-authorization", "Cookie"} {
		if ValidateHeader(bad) == nil {
			t.Errorf("ValidateHeader(%q) accepted", bad)
		}
	}
}
