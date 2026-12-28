package config

import (
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/disintegrator/ets-iron/internal/access"
	"github.com/disintegrator/ets-iron/internal/rewrite"
)

// example is close to the README's: two GitHub accounts behind the same
// placeholder, told apart by profile.
const example = `
let github = {
	placeholder: "__secret_github_token"
	hosts: ["api.github.com", "github.com", "uploads.github.com"]
	schemes: ["bearer", "token", "basic"]
}

providers: {
	github_work: github & {
		source: {
			command: ["gh", "auth", "token", "--hostname", "github.com"]
			unset_env: ["GH_TOKEN", "GITHUB_TOKEN"]
		}
		refresh_interval: "2m"
		max_token_age:    "8h"
	}
	github_personal: github & {source: command: ["other-gh"]}
	gcloud: {
		placeholder: "__secret_gcloud_token"
		hosts: ["*.googleapis.com"]
		source: command: ["gcloud", "auth", "print-access-token"]
		stubs: [{host: "oauth2.googleapis.com", path: "/token"}]
	}
}

let base = {gcloud: {}}

profiles: {
	personal: base & {github_personal: {}}
	work: base & {
		github_work: only: [
			{methods: ["GET", "HEAD"], paths: ["/repos/acme/*"]},
			{methods: ["POST"], paths: ["/repos/acme/*/pulls"]},
		]
	}
	work_readonly: work & {gcloud: only: [{methods: ["GET"]}]}
}

callers: {
	work_vm: {addresses: ["100.64.0.11", "fd7a::/64"], profile: "work"}
	laptop: {addresses: ["100.64.0.12"], profile: "personal"}
	sandbox_vms: {tailscale: tags: ["tag:sandbox"], profile: "work"}
}
default_profile: "work_readonly"
`

func parse(t *testing.T, doc string) *Config {
	t.Helper()
	cfg, err := Parse([]byte(doc), "/cfg/config.cue")
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestParseExample(t *testing.T) {
	cfg := parse(t, example)
	if cfg.Listen != "" || cfg.SocketMode != 0o600 || cfg.LogLevel != slog.LevelInfo || cfg.File != "/cfg/config.cue" {
		t.Errorf("top level = %+v", cfg)
	}
	if len(cfg.Providers) != 3 {
		t.Fatalf("providers = %d", len(cfg.Providers))
	}
	gh := cfg.Providers[0]
	if gh.Name != "github_work" || gh.Placeholder != "__secret_github_token" ||
		!reflect.DeepEqual(gh.Source.Command, []string{"gh", "auth", "token", "--hostname", "github.com"}) ||
		!reflect.DeepEqual(gh.Source.UnsetEnv, []string{"GH_TOKEN", "GITHUB_TOKEN"}) || gh.Source.Timeout != DefaultCommandTimeout ||
		!reflect.DeepEqual(gh.Headers, []string{"Authorization"}) ||
		!reflect.DeepEqual(gh.Schemes, []rewrite.Scheme{rewrite.Bearer, rewrite.Token, rewrite.Basic}) ||
		gh.RefreshInterval != 2*time.Minute || gh.MaxTokenAge != 8*time.Hour || gh.AllowForeignCredentials || len(gh.Stubs) != 0 {
		t.Errorf("github_work = %+v", gh)
	}
	if got := hostStrings(gh); got != "api.github.com,github.com,uploads.github.com" {
		t.Errorf("hosts = %s", got)
	}
	gc := cfg.Providers[2]
	if gc.Name != "gcloud" || !reflect.DeepEqual(gc.Schemes, DefaultSchemes) || gc.RefreshInterval != DefaultRefreshInterval ||
		len(gc.Stubs) != 1 || gc.Stubs[0].Host.String() != "oauth2.googleapis.com" || gc.Stubs[0].Path != "/token" {
		t.Errorf("gcloud = %+v", gc)
	}

	reads := access.Limit{Methods: []string{"GET", "HEAD"}, Paths: []string{"/repos/acme/*"}}
	pulls := access.Limit{Methods: []string{"POST"}, Paths: []string{"/repos/acme/*/pulls"}}
	for name, want := range map[string]map[string][]access.Limit{
		"personal":      {"gcloud": nil, "github_personal": nil},
		"work":          {"gcloud": nil, "github_work": {reads, pulls}},
		"work_readonly": {"gcloud": {{Methods: []string{"GET"}}}, "github_work": {reads, pulls}},
	} {
		got := map[string][]access.Limit{}
		for _, g := range cfg.Access.Profile(name).Grants {
			got[g.Provider] = g.Only
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("profile %s = %v\nwant %v", name, got, want)
		}
	}
	if c := cfg.Access.Callers[2]; c.Name != "sandbox_vms" || c.Match() != "tag:sandbox" || !cfg.Access.UsesTags() {
		t.Errorf("caller by tag = %+v", c)
	}
	for remote, want := range map[string]string{"100.64.0.11:1": "work", "[fd7a::9]:1": "work", "100.64.0.12:1": "personal", "9.9.9.9:1": "work_readonly"} {
		if got := cfg.Access.Identify(remote, noTags).ProfileName(); got != want {
			t.Errorf("profile of %s = %q, want %q", remote, got, want)
		}
	}
}

func noTags(netip.Addr) ([]string, error) { return nil, nil }

func hostStrings(p Provider) string {
	s := make([]string, len(p.Hosts))
	for i, h := range p.Hosts {
		s[i] = h.String()
	}
	return strings.Join(s, ",")
}

func TestParseOptionalSettings(t *testing.T) {
	home, _ := os.UserHomeDir()
	cfg := parse(t, `
listen:      "unix:///tmp/x/transform.sock"
socket_mode: "0660"
log_level:   "debug"
path: ["~/.local/share/mise/shims", "/opt/homebrew/bin"]
providers: minimal: {
	placeholder: "p1"
	hosts: ["API.Example.com."]
	headers: ["x-api-key"]
	source: {
		command: ["~/bin/print-token", "--flag"]
		set_env: {CLOUDSDK_CONFIG: "/x", EMPTY: ""}
		timeout: "5s"
	}
	allow_foreign_credentials: true
}
`)
	if cfg.Listen != "unix:///tmp/x/transform.sock" || cfg.SocketMode != 0o660 || cfg.LogLevel != slog.LevelDebug {
		t.Errorf("top level = %+v", cfg)
	}
	if !reflect.DeepEqual(cfg.Path, []string{filepath.Join(home, ".local/share/mise/shims"), "/opt/homebrew/bin"}) {
		t.Errorf("path = %v", cfg.Path)
	}
	p := cfg.Providers[0]
	if p.Source.Command[0] != filepath.Join(home, "bin/print-token") || p.Source.Command[1] != "--flag" ||
		p.Source.Timeout != 5*time.Second || !reflect.DeepEqual(p.Source.SetEnv, map[string]string{"CLOUDSDK_CONFIG": "/x", "EMPTY": ""}) {
		t.Errorf("source = %+v", p.Source)
	}
	if hostStrings(p) != "api.example.com" || !p.AllowForeignCredentials || len(p.Schemes) != 0 || !reflect.DeepEqual(p.Headers, []string{"x-api-key"}) {
		t.Errorf("provider = %+v", p)
	}
	if !cfg.Access.Open() {
		t.Error("a config without profiles is open")
	}
}

func TestSocketModeForms(t *testing.T) {
	for in, want := range map[string]fs.FileMode{"0600": 0o600, "660": 0o660, "0o640": 0o640} {
		if cfg := parse(t, `socket_mode: "`+in+"\"\n"+minimal); cfg.SocketMode != want {
			t.Errorf("%s: mode = %o, want %o", in, cfg.SocketMode, want)
		}
	}
}

func TestParseSources(t *testing.T) {
	home, _ := os.UserHomeDir()
	for in, want := range map[string]Source{
		`file: "~/.secrets/x"`: {File: filepath.Join(home, ".secrets/x")},
		`{file: "/x.json", json: {token: "a.b", expiry: "a.c"}}`: {File: "/x.json", JSON: &JSONFields{Token: "a.b", Expiry: "a.c"}},
		`env: "API_KEY"`:                     {Env: "API_KEY"},
		`{command: ["c"], json: token: "t"}`: {Command: []string{"c"}, Timeout: DefaultCommandTimeout, JSON: &JSONFields{Token: "t"}},
	} {
		if got := parse(t, replaced(`command: ["tok"]`, in)).Providers[0].Source; !reflect.DeepEqual(got, want) {
			t.Errorf("%s = %+v, want %+v", in, got, want)
		}
	}
}

const minimal = `
providers: p: {
	placeholder: "ph"
	hosts: ["example.com"]
	source: command: ["tok"]
}
`

// with adds fields to the minimal provider.
func with(fields string) string { return minimal + "providers: p: {" + fields + "}\n" }

// replaced changes the minimal provider.
func replaced(old, new string) string { return strings.Replace(minimal, old, new, 1) }

func TestParseErrors(t *testing.T) {
	second := strings.Replace(minimal, "providers: p:", "providers: q:", 1)
	const stub = `stubs: [{host: "oauth2.example.com", path: "/token"}]`
	tests := []struct {
		name string
		doc  string
		want string
	}{
		{"syntax", "listen: ", "config.cue"},
		{"no providers", `log_level: "info"`, "no providers"},
		{"unknown top-level key", "lisen: \"x\"\n" + minimal, "line 1: lisen: field not allowed"},
		{"unknown provider key", with(`unsetenv: []`), "providers.p.unsetenv: field not allowed"},
		{"unknown stub key", with(`stubs: [{host: "a.example", path: "/t", method: "POST"}]`), "method: field not allowed"},
		{"import", "import \"example.com/x\"\nlisten: x.y\n" + minimal, "example.com/x"},
		{"wrong type", with(`refresh_interval: 120`), "providers.p.refresh_interval: conflicting values"},
		{"not concrete", with(`refresh_interval: string`), "providers.p.refresh_interval"},
		{"bad log level", "log_level: \"loud\"\n" + minimal, `log_level "loud"`},
		{"socket mode for others", "socket_mode: \"0666\"\n" + minimal, "must not grant access to other users"},
		{"socket mode not octal", "socket_mode: \"rw\"\n" + minimal, "not an octal file mode"},
		{"socket mode too big", "socket_mode: \"7770\"\n" + minimal, "not a permission mode"},
		{"relative path entry", "path: [\"bin\"]\n" + minimal, `path: "bin" must be an absolute path`},
		{"relative tls file", "tls_cert: \"c.pem\"\n" + minimal, "tls_cert"},
		{"bad name", replaced("p:", `"has space":`), `name "has space"`},
		{"missing source", replaced(`source: command: ["tok"]`, ""), "providers.p.source: field is required but not present"},
		{"empty source", replaced(`command: ["tok"]`, "{}"), "set exactly one of command, file and env"},
		{"two sources", with(`source: env: "TOKEN"`), "providers.p.source: set exactly one of command, file and env"},
		{"empty command", replaced(`["tok"]`, `[""]`), "must name a program"},
		{"relative file", replaced(`command: ["tok"]`, `file: "token"`), "source.file"},
		{"env with command settings", replaced(`command: ["tok"]`, `{env: "TOKEN", timeout: "1s"}`), "apply only to command"},
		{"env as JSON", replaced(`command: ["tok"]`, `{env: "TOKEN", json: token: "a"}`), "json applies only to command and file"},
		{"bad env name", replaced(`command: ["tok"]`, `env: "A=B"`), "not an environment variable name"},
		{"JSON without a token", with(`source: json: expiry: "a"`), "source.json.token: field is required"},
		{"bad JSON path", with(`source: json: token: "a..b"`), "is not a path"},
		{"relative command path", replaced(`["tok"]`, `["bin/tok"]`), "command[0]"},
		{"missing placeholder", replaced(`placeholder: "ph"`, ""), "providers.p.placeholder: field is required"},
		{"placeholder with colon", replaced(`"ph"`, `"a:b"`), "placeholder must not contain"},
		{"no hosts", replaced(`["example.com"]`, `[]`), "hosts must not be empty"},
		{"bare star host", replaced(`["example.com"]`, `["*"]`), `host "*"`},
		{"tld wildcard", replaced(`["example.com"]`, `["*.com"]`), "at least two labels"},
		{"host with port", replaced(`["example.com"]`, `["example.com:443"]`), "without a port"},
		{"unknown scheme", with(`schemes: ["digest"]`), `unknown scheme "digest"`},
		{"bad header", with(`headers: ["x key"]`), "not a header name"},
		{"reserved header", with(`headers: ["cookie"]`), "Cookie header"},
		{"schemes without Authorization", with(`headers: ["x-api-key"], schemes: ["bearer"]`), "schemes apply to the Authorization header"},
		{"bad duration", with(`refresh_interval: "two minutes"`), `not a duration`},
		{"tiny interval", with(`refresh_interval: "10ms"`), "too short"},
		{"max age below interval", with(`refresh_interval: "1h", max_token_age: "30m"`), "must be longer than refresh_interval"},
		{"zero timeout", with(`source: timeout: "0s"`), "timeout must be positive"},
		{"PATH in set_env", with(`source: set_env: PATH: "/x"`), "top-level path setting"},
		{"set_env also unset", with(`source: {unset_env: ["A"], set_env: A: "1"}`), "A is also in unset_env"},
		{"bad unset_env", with(`source: unset_env: ["A=B"]`), "not an environment variable name"},
		{"stub without slash", with(`stubs: [{host: "oauth2.example.com", path: "token"}]`), "must start with /"},
		{"stub bad host", with(`stubs: [{host: "*", path: "/token"}]`), "stubs[0]"},

		// Without profiles, every provider is within every caller's reach.
		{"shared placeholder and host", minimal + second, `providers "p" and "q" share a placeholder and both claim hosts matching example.com`},
		{"shared placeholder, wildcard", replaced(`"example.com"`, `"*.example.com"`) + second, `matching *.example.com and example.com`},
		{"shared stub", with(stub) + strings.Replace(second, `"ph"`, `"ph2"`, 1) + "providers: q: " + stub, "both stub oauth2.example.com/token"},

		{"profile with an unknown provider", minimal + `profiles: a: nope: {}`, `profiles.a.nope: there is no provider "nope"`},
		{"profile conflict", minimal + second + `profiles: a: {p: {}, q: {}}`, "profiles.a: providers \"p\" and \"q\" share a placeholder"},
		{"unknown grant key", minimal + `profiles: a: p: methods: ["GET"]`, "profiles.a.p.methods: field not allowed"},
		{"unknown method", minimal + `profiles: a: p: only: [{methods: ["PSOT"]}]`, `profiles.a.p.only[0]: unknown method "PSOT": use GET, HEAD`},
		{"bad grant path", minimal + `profiles: a: p: only: [{paths: ["repos"]}]`, "must start with /"},
		{"empty only", minimal + `profiles: a: p: only: []`, "only is empty"},
		{"limit without limits", minimal + `profiles: a: p: only: [{}]`, "set methods or paths"},
		{"no methods", minimal + `profiles: a: p: only: [{methods: []}]`, "methods must not be empty"},
		{"loosening an inherited limit", minimal + "let a = {p: only: [{methods: [\"GET\"]}]}\nprofiles: b: a & {p: only: [{methods: [\"POST\"]}]}", "conflicting values"},
		{"caller with an unknown profile", minimal + "profiles: a: p: {}\ncallers: c: {addresses: [\"10.0.0.1\"], profile: \"b\"}", `callers.c: there is no profile "b"`},
		{"caller without addresses", minimal + "profiles: a: p: {}\ncallers: c: {addresses: [], profile: \"a\"}", "addresses must not be empty"},
		{"bad address", minimal + "profiles: a: p: {}\ncallers: c: {addresses: [\"vm.local\"], profile: \"a\"}", "is not an IP address"},
		{"address in two callers", minimal + "profiles: a: p: {}\ncallers: {c: {addresses: [\"10.0.0.0/8\"], profile: \"a\"}, d: {addresses: [\"10.0.0.1\"], profile: \"a\"}}", `also covered by caller "c" (10.0.0.0/8)`},
		{"caller by tag and address", minimal + "profiles: a: p: {}\ncallers: c: {tailscale: tags: [\"tag:x\"], addresses: [\"10.0.0.1\"], profile: \"a\"}", "callers.c: set exactly one of tailscale and addresses; to match either, write two callers"},
		{"caller by nothing", minimal + "profiles: a: p: {}\ncallers: c: profile: \"a\"", "callers.c: set exactly one of tailscale and addresses"},
		{"misspelled caller field", minimal + "profiles: a: p: {}\ncallers: c: {adresses: [\"10.0.0.1\"], profile: \"a\"}", "callers.c: set exactly one of tailscale and addresses"},
		{"no tags", minimal + "profiles: a: p: {}\ncallers: c: {tailscale: tags: [], profile: \"a\"}", "tags must not be empty"},
		{"bad tag", minimal + "profiles: a: p: {}\ncallers: c: {tailscale: tags: [\"infra\"], profile: \"a\"}", `"infra" is not a Tailscale tag`},
		{"tag in two callers", minimal + "profiles: a: p: {}\ncallers: {c: {tailscale: tags: [\"tag:x\"], profile: \"a\"}, d: {tailscale: tags: [\"tag:x\"], profile: \"a\"}}", `tag:x also belongs to caller "c"`},
		{"unknown default profile", minimal + "profiles: a: p: {}\ndefault_profile: \"b\"", `default_profile: there is no profile "b"`},
		{"callers without profiles", minimal + `callers: c: {addresses: ["10.0.0.1"], profile: "a"}`, "need profiles to refer to"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.doc), "/cfg/config.cue")
			if err == nil {
				t.Fatalf("expected an error containing %q", tt.want)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v\nwant it to contain %q", err, tt.want)
			}
			if n := strings.Count(err.Error(), "\n"); n > 4 {
				t.Errorf("the error is %d lines long:\n%v", n, err)
			}
		})
	}
}

func TestSharedPlaceholderIsFineApart(t *testing.T) {
	second := strings.Replace(minimal, "providers: p:", "providers: q:", 1)
	parse(t, minimal+second+"profiles: {a: p: {}, b: q: {}}")
	parse(t, minimal+strings.Replace(second, "example.com", "example.org", 1))
	// Two providers on one host are told apart by their placeholders.
	parse(t, minimal+strings.Replace(second, `"ph"`, `"ph2"`, 1))
}

func TestParseReportsEveryError(t *testing.T) {
	_, err := Parse([]byte(`
log_level: "loud"
providers: a: {
	placeholder: "a:b"
	hosts: ["*"]
	schemes: ["digest"]
	source: command: ["x"]
}
`), "/cfg/config.cue")
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, want := range []string{"log_level", "placeholder", `host "*"`, "digest"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q:\n%v", want, err)
		}
	}
}

func TestTOMLIsPointedAtTheUpgrade(t *testing.T) {
	if _, err := Parse(nil, "/cfg/old.toml"); err == nil || !strings.Contains(err.Error(), "#upgrading-from-toml") {
		t.Errorf("a .toml path: %v", err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(filepath.Join(dir, "config.cue")); err == nil || !strings.Contains(err.Error(), "config.toml is no longer read") {
		t.Errorf("config.toml next to a missing config.cue: %v", err)
	}
}

func TestDefaultPath(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "/xdg")
	if p, err := DefaultPath(); err != nil || p != "/xdg/ets-iron/config.cue" {
		t.Errorf("with XDG_CONFIG_HOME: %q, %v", p, err)
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, xdg := range []string{"", "relative/dir"} {
		t.Setenv("XDG_CONFIG_HOME", xdg)
		if p, err := DefaultPath(); err != nil || p != filepath.Join(home, ".config", "ets-iron", "config.cue") {
			t.Errorf("XDG_CONFIG_HOME=%q: %q, %v", xdg, p, err)
		}
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)

	_, err := Load("")
	if err == nil || !strings.Contains(err.Error(), "no config file at "+filepath.Join(dir, "ets-iron", "config.cue")) {
		t.Fatalf("missing default config: %v", err)
	}

	path := filepath.Join(dir, "custom.cue")
	if err := os.WriteFile(path, []byte(example), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	cfg, err := Load("custom.cue")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.File != path {
		t.Errorf("File = %q, want the absolute path %q", cfg.File, path)
	}
}

// The schema is what people and coding agents learn the format from.
func TestSchemaExplainsItself(t *testing.T) {
	// Its example is a valid config.
	_, rest, ok := strings.Cut(Schema(), "// Example:\n//\n")
	if !ok {
		t.Fatal("no example")
	}
	var doc strings.Builder
	for _, line := range strings.Split(rest, "\n") {
		text, ok := strings.CutPrefix(line, "//\t")
		if !ok {
			break
		}
		doc.WriteString(text + "\n")
	}
	if cfg := parse(t, doc.String()); len(cfg.Access.Callers) != 1 {
		t.Errorf("example = %+v", cfg)
	}
	// The values that only Go knows are spelled out, and so are the defaults.
	for _, m := range methods {
		if !strings.Contains(Schema(), m) {
			t.Errorf("the schema does not mention the method %s", m)
		}
	}
	for _, s := range []rewrite.Scheme{rewrite.Bearer, rewrite.Token, rewrite.Basic} {
		if !strings.Contains(Schema(), `"`+string(s)+`"`) {
			t.Errorf("the schema does not mention the scheme %s", s)
		}
	}
	for text, d := range map[string]time.Duration{"2m": DefaultRefreshInterval, "8h": DefaultMaxTokenAge, "30s": DefaultCommandTimeout} {
		if got, _ := time.ParseDuration(text); got != d {
			t.Errorf("the schema says the default is %s, but it is %s", text, d)
		}
	}
	_, err := Parse([]byte("nope: 1"), "/c.cue")
	if err == nil || !strings.Contains(err.Error(), "config schema") {
		t.Errorf("an unknown field does not point at the schema: %v", err)
	}
}
