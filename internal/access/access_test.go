package access

import (
	"errors"
	"net/netip"
	"testing"
)

func TestMatchPath(t *testing.T) {
	for _, tt := range []struct {
		pattern, path string
		want          bool
	}{
		{"/repos/acme/*", "/repos/acme/x", true},
		{"/repos/acme/*", "/repos/acme/x/pulls/1", true},
		{"/repos/acme/*", "/repos/acme", true},
		{"/repos/acme/*", "/repos/acme-evil/x", false},
		{"/repos/acme/*", "/repos", false},
		{"/repos/acme/*/pulls", "/repos/acme/x/pulls", true},
		{"/repos/acme/*/pulls", "/repos/acme/x/y/pulls", false},
		{"/repos/acme/*/pulls", "/repos/acme/x/pulls/1", false},
		{"/repos/acme/*/pulls/*", "/repos/acme/x/pulls/1", true},
		{"/repos/acme/*/pulls/*", "/repos/acme/x/issues/1", false},
		{"/acme/web*/info/refs", "/acme/web.git/info/refs", true},
		{"/user", "/user", true},
		{"/user", "/users", false},
		{"/user", "/user/", false},
		{"/*", "/", true},
		{"/*", "/anything/at/all", true},
	} {
		if got := MatchPath(tt.pattern, tt.path); got != tt.want {
			t.Errorf("MatchPath(%q, %q) = %v", tt.pattern, tt.path, got)
		}
	}
}

func TestGrantAllows(t *testing.T) {
	g := Grant{Only: []Limit{
		{Methods: []string{"GET", "HEAD"}, Paths: []string{"/repos/acme/*"}},
		{Methods: []string{"POST"}, Paths: []string{"/repos/acme/*/pulls"}},
	}}
	const base = "https://api.github.com"
	for _, tt := range []struct {
		name, method, url string
		overrides         []string
		want              bool
	}{
		{"read", "GET", base + "/repos/acme/x", nil, true},
		{"read with a query", "GET", base + "/repos/acme/x?per_page=1", nil, true},
		{"path-only URL", "GET", "/repos/acme/x", nil, true},
		{"write where only reads are allowed", "POST", base + "/repos/acme/x/issues", nil, false},
		{"write that is allowed", "POST", base + "/repos/acme/x/pulls", nil, true},
		{"limits do not combine", "DELETE", base + "/repos/acme/x/pulls", nil, false},
		{"other path", "GET", base + "/repos/other/x", nil, false},
		{"dot segments", "GET", base + "/repos/acme/../other/x", nil, false},
		{"encoded dot segments", "GET", base + "/repos/acme/%2e%2e/other/x", nil, false},
		{"encoded slash and dots", "GET", base + "/repos/acme/x%2F..%2F..%2Fother", nil, false},
		{"empty segment", "GET", base + "/repos/acme//x", nil, false},
		{"backslash", "GET", base + "/repos/acme/..%5Cother", nil, false},
		{"encoded slash that both readings allow", "GET", base + "/repos/acme/x/git/refs/heads%2Fmain", nil, true},
		{"encoded slash in the literal part", "GET", base + "/repos/acme%2Fx", nil, false},
		{"encoded slash changes the shape", "POST", base + "/repos/acme/x%2Fy/pulls", nil, false},
		{"method override", "GET", base + "/repos/acme/x", []string{"DELETE"}, false},
		{"harmless method override", "GET", base + "/repos/acme/x", []string{"head"}, true},
		{"unparsable URL", "GET", "https://%zz", nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := g.Allows(Request{Method: tt.method, URL: tt.url, Overrides: tt.overrides}); got != tt.want {
				t.Errorf("Allows = %v", got)
			}
		})
	}
	if !(Grant{}).Allows(Request{Method: "DELETE", URL: base + "/a/../b"}) {
		t.Error("a grant without limits covers every request")
	}
}

func TestIdentify(t *testing.T) {
	p := &Policy{
		Profiles: []Profile{{Name: "work", Grants: []Grant{{Provider: "github"}}}, {Name: "basic"}},
		Callers: []Caller{
			{Name: "vm", Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.11/32")}, Profile: "work"},
			{Name: "lab", Addresses: []netip.Prefix{netip.MustParsePrefix("fd7a::/16")}, Profile: "basic"},
		},
	}
	for _, tt := range []struct{ remote, caller, profile string }{
		{"100.64.0.11:50469", "vm", "work"},
		{"100.64.0.11", "vm", "work"},
		{"[::ffff:100.64.0.11]:1", "vm", "work"},
		{"[fd7a::1]:1", "lab", "basic"},
		{"[fd7a::1%en0]:1", "lab", "basic"},
		{"100.64.0.12:1", "", ""},
		{"", "", ""},
		{"not an address", "", ""},
	} {
		s := p.Identify(tt.remote, nil)
		if s.Caller != tt.caller || s.ProfileName() != tt.profile {
			t.Errorf("Identify(%q) = %q, %q", tt.remote, s.Caller, s.ProfileName())
		}
	}
	if _, ok := p.Identify("100.64.0.12:1", nil).Grant("github"); ok {
		t.Error("an unlisted caller was granted a provider")
	}
	p.Default = "basic"
	if s := p.Identify("100.64.0.12:1", nil); s.Caller != "" || s.ProfileName() != "basic" {
		t.Errorf("default profile: %+v", s)
	}
	if _, ok := (&Policy{}).Identify("1.2.3.4:5", nil).Grant("anything"); !ok {
		t.Error("a policy without profiles grants everything")
	}
}

func TestParseAddress(t *testing.T) {
	for in, want := range map[string]string{
		"100.64.0.11": "100.64.0.11/32", "::ffff:10.0.0.1": "10.0.0.1/32", "10.0.0.0/8": "10.0.0.0/8", "fd7a::1": "fd7a::1/128",
	} {
		if got, err := ParseAddress(in); err != nil || got.String() != want {
			t.Errorf("ParseAddress(%q) = %v, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "vm.example", "10.0.0.1/8", "10.0.0.0/33", "fe80::1%en0", "::ffff:10.0.0.0/104"} {
		if got, err := ParseAddress(in); err == nil {
			t.Errorf("ParseAddress(%q) = %v, want an error", in, got)
		}
	}
}

func TestValidatePath(t *testing.T) {
	for _, ok := range []string{"/", "/*", "/a/*/b", "/a/", "/a/b*"} {
		if err := ValidatePath(ok); err != nil {
			t.Error(err)
		}
	}
	for _, bad := range []string{"", "a", "/a/**", "/a//b", "/../a", "/a?x=1", "/[a"} {
		if ValidatePath(bad) == nil {
			t.Errorf("ValidatePath(%q) accepted", bad)
		}
	}
}

func TestIdentifyByTag(t *testing.T) {
	p := &Policy{
		Profiles: []Profile{{Name: "work", Grants: []Grant{{Provider: "github"}}}, {Name: "limited"}, {Name: "basic", Grants: []Grant{{Provider: "github"}}}},
		Callers: []Caller{
			{Name: "vms", Tags: []string{"tag:vm", "tag:box"}, Profile: "work"},
			{Name: "same", Tags: []string{"tag:same"}, Profile: "work"},
			{Name: "ci", Tags: []string{"tag:ci"}, Profile: "limited"},
			{Name: "exception", Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.9/32")}, Profile: "limited"},
		},
		Default: "basic",
	}
	down := errors.New("down")
	tags := func(a netip.Addr) ([]string, error) {
		switch a.String() {
		case "100.64.0.1":
			return []string{"tag:x", "tag:box"}, nil
		case "100.64.0.2":
			return []string{"tag:vm", "tag:same"}, nil
		case "100.64.0.3":
			return []string{"tag:vm", "tag:ci"}, nil
		case "100.64.0.4":
			return nil, down
		case "100.64.0.9":
			t.Error("looked up a machine that is listed by address")
		}
		return nil, nil
	}
	for _, tt := range []struct {
		remote, caller, profile string
		err                     error
	}{
		{"100.64.0.1:5", "vms", "work", nil},
		{"100.64.0.2:5", "vms", "work", nil}, // two callers, one profile
		{"100.64.0.3:5", "", "", ErrSeveralCallers},
		{"100.64.0.4:5", "", "", down}, // not the default profile
		{"100.64.0.5:5", "", "basic", nil},
		{"100.64.0.9:5", "exception", "limited", nil},
	} {
		s := p.Identify(tt.remote, tags)
		if s.Caller != tt.caller || s.ProfileName() != tt.profile || !errors.Is(s.Err, tt.err) {
			t.Errorf("Identify(%s) = %+v", tt.remote, s)
		}
		if _, ok := s.Grant("github"); s.Err != nil && ok {
			t.Errorf("%s: an unidentified caller was granted a provider", tt.remote)
		}
	}
}

func TestValidateTag(t *testing.T) {
	for in, ok := range map[string]bool{"tag:my-sandbox": true, "tag:a1": true, "infra": false, "tag:": false, "tag:1a": false, "tag:a b": false, "tag:*": false} {
		if (ValidateTag(in) == nil) != ok {
			t.Errorf("ValidateTag(%q) = %v", in, ValidateTag(in))
		}
	}
}
