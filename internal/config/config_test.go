package config

import (
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/disintegrator/ets-iron/internal/rewrite"
)

// contractExample is the config the dotfiles repositories write. Its field
// names are a contract: this test must keep passing unchanged.
const contractExample = `
# optional top-level: listen, socket_mode, log_level

[[provider]]
name        = "github"
command     = ["gh", "auth", "token", "--hostname", "github.com"]
unset_env   = ["GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN"]
placeholder = "__secret_github_token"
hosts       = ["api.github.com", "github.com", "uploads.github.com"]
schemes     = ["bearer", "token", "basic"]
refresh_interval = "2m"
max_token_age    = "8h"

[[provider]]
name        = "gcloud"
command     = ["gcloud", "auth", "print-access-token"]
unset_env   = ["CLOUDSDK_AUTH_ACCESS_TOKEN"]
placeholder = "__secret_gcloud_token"
hosts       = ["*.googleapis.com"]
schemes     = ["bearer"]

  [[provider.stub]]
  host = "oauth2.googleapis.com"
  path = "/token"
`

func parse(t *testing.T, doc string) *Config {
	t.Helper()
	cfg, err := Parse([]byte(doc), "/cfg/config.toml")
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestParseContractExample(t *testing.T) {
	cfg := parse(t, contractExample)

	if cfg.Listen != "" || cfg.SocketMode != 0o600 || cfg.LogLevel != slog.LevelInfo || cfg.File != "/cfg/config.toml" {
		t.Errorf("top level = %+v", cfg)
	}
	if len(cfg.Providers) != 2 {
		t.Fatalf("providers = %d", len(cfg.Providers))
	}

	gh := cfg.Providers[0]
	if gh.Name != "github" || gh.Placeholder != "__secret_github_token" ||
		!reflect.DeepEqual(gh.Command, []string{"gh", "auth", "token", "--hostname", "github.com"}) ||
		!reflect.DeepEqual(gh.UnsetEnv, []string{"GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN"}) ||
		!reflect.DeepEqual(gh.Schemes, []rewrite.Scheme{rewrite.Bearer, rewrite.Token, rewrite.Basic}) ||
		gh.RefreshInterval != 2*time.Minute || gh.MaxTokenAge != 8*time.Hour || gh.CommandTimeout != DefaultCommandTimeout ||
		gh.AllowForeignCredentials || len(gh.Stubs) != 0 {
		t.Errorf("github = %+v", gh)
	}
	if got := hostStrings(gh); got != "api.github.com,github.com,uploads.github.com" {
		t.Errorf("github hosts = %s", got)
	}

	gc := cfg.Providers[1]
	if gc.Name != "gcloud" || gc.Placeholder != "__secret_gcloud_token" ||
		!reflect.DeepEqual(gc.UnsetEnv, []string{"CLOUDSDK_AUTH_ACCESS_TOKEN"}) ||
		!reflect.DeepEqual(gc.Schemes, []rewrite.Scheme{rewrite.Bearer}) ||
		gc.RefreshInterval != DefaultRefreshInterval || gc.MaxTokenAge != DefaultMaxTokenAge {
		t.Errorf("gcloud = %+v", gc)
	}
	if got := hostStrings(gc); got != "*.googleapis.com" {
		t.Errorf("gcloud hosts = %s", got)
	}
	if len(gc.Stubs) != 1 || gc.Stubs[0].Host.String() != "oauth2.googleapis.com" || gc.Stubs[0].Path != "/token" {
		t.Errorf("gcloud stubs = %+v", gc.Stubs)
	}
	if p, ok := cfg.Provider("gcloud"); !ok || p.Name != "gcloud" {
		t.Error("Provider(gcloud)")
	}
	if _, ok := cfg.Provider("nope"); ok {
		t.Error("Provider(nope)")
	}
}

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
listen      = "unix:///tmp/x/transform.sock"
socket_mode = "0660"
log_level   = "debug"
path        = ["~/.local/share/mise/shims", "/opt/homebrew/bin"]

[[provider]]
name        = "minimal"
command     = ["~/bin/print-token", "--flag"]
placeholder = "p1"
hosts       = ["API.Example.com."]
env         = { CLOUDSDK_CONFIG = "/x", EMPTY = "" }
command_timeout = "5s"
allow_foreign_credentials = true
`)
	if cfg.Listen != "unix:///tmp/x/transform.sock" || cfg.SocketMode != 0o660 || cfg.LogLevel != slog.LevelDebug {
		t.Errorf("top level = %+v", cfg)
	}
	if !reflect.DeepEqual(cfg.Path, []string{filepath.Join(home, ".local/share/mise/shims"), "/opt/homebrew/bin"}) {
		t.Errorf("path = %v", cfg.Path)
	}
	p := cfg.Providers[0]
	if p.Command[0] != filepath.Join(home, "bin/print-token") || p.Command[1] != "--flag" {
		t.Errorf("command = %v", p.Command)
	}
	if !reflect.DeepEqual(p.Schemes, DefaultSchemes) {
		t.Errorf("default schemes = %v", p.Schemes)
	}
	if hostStrings(p) != "api.example.com" || p.CommandTimeout != 5*time.Second || !p.AllowForeignCredentials {
		t.Errorf("provider = %+v", p)
	}
	if !reflect.DeepEqual(p.Env, map[string]string{"CLOUDSDK_CONFIG": "/x", "EMPTY": ""}) {
		t.Errorf("env = %v", p.Env)
	}
}

func TestSocketModeForms(t *testing.T) {
	for doc, want := range map[string]fs.FileMode{
		`socket_mode = "0600"`:  0o600,
		`socket_mode = "660"`:   0o660,
		`socket_mode = "0o640"`: 0o640,
		`socket_mode = 0o660`:   0o660,
	} {
		cfg := parse(t, doc+"\n"+minimalProvider)
		if cfg.SocketMode != want {
			t.Errorf("%s: mode = %o, want %o", doc, cfg.SocketMode, want)
		}
	}
}

const minimalProvider = `
[[provider]]
name = "p"
command = ["tok"]
placeholder = "ph"
hosts = ["example.com"]
`

func TestParseErrors(t *testing.T) {
	tests := []struct {
		name string
		doc  string
		want string
	}{
		{"syntax", "listen = ", "config.toml"},
		{"no providers", `log_level = "info"`, "no providers"},
		{"unknown top-level key", "lisen = \"x\"\n" + minimalProvider, `unknown keys: lisen`},
		{"unknown provider key", strings.Replace(minimalProvider, `name = "p"`, "name = \"p\"\nunsetenv = []", 1), "unknown keys: provider.unsetenv"},
		{"unknown stub key", minimalProvider + "[[provider.stub]]\nhost = \"a.example\"\npath = \"/t\"\nmethod = \"POST\"\n", "provider.stub.method"},
		{"bad log level", "log_level = \"loud\"\n" + minimalProvider, `log_level "loud"`},
		{"socket mode for others", "socket_mode = \"0666\"\n" + minimalProvider, "must not grant access to other users"},
		{"socket mode not octal", "socket_mode = \"rw\"\n" + minimalProvider, "not an octal file mode"},
		{"socket mode too big", "socket_mode = \"7777\"\n" + minimalProvider, "not a permission mode"},
		{"relative path entry", "path = [\"bin\"]\n" + minimalProvider, `path: "bin" must be an absolute path`},
		{"relative tls file", "tls_cert = \"c.pem\"\n" + minimalProvider, "tls_cert"},
		{"missing name", `
[[provider]]
command = ["x"]
placeholder = "p"
hosts = ["example.com"]`, "provider #1: name is required"},
		{"bad name", strings.Replace(minimalProvider, `"p"`, `"has space"`, 1), `name "has space"`},
		{"missing command", strings.Replace(minimalProvider, `command = ["tok"]`, "", 1), "command is required"},
		{"empty command", strings.Replace(minimalProvider, `["tok"]`, `[""]`, 1), "command is required"},
		{"relative command path", strings.Replace(minimalProvider, `["tok"]`, `["bin/tok"]`, 1), "command[0]"},
		{"missing placeholder", strings.Replace(minimalProvider, `placeholder = "ph"`, "", 1), "placeholder must not be empty"},
		{"placeholder with colon", strings.Replace(minimalProvider, `"ph"`, `"a:b"`, 1), "placeholder must not contain"},
		{"missing hosts", strings.Replace(minimalProvider, `hosts = ["example.com"]`, "", 1), "hosts is required"},
		{"bare star host", strings.Replace(minimalProvider, `["example.com"]`, `["*"]`, 1), `host "*"`},
		{"tld wildcard", strings.Replace(minimalProvider, `["example.com"]`, `["*.com"]`, 1), "at least two labels"},
		{"host with port", strings.Replace(minimalProvider, `["example.com"]`, `["example.com:443"]`, 1), "without a port"},
		{"unknown scheme", minimalProvider + `schemes = ["digest"]`, `unknown scheme "digest"`},
		{"duration as integer", minimalProvider + `refresh_interval = 120`, `write it as a string`},
		{"bad duration", minimalProvider + `refresh_interval = "two minutes"`, `not a duration`},
		{"tiny interval", minimalProvider + `refresh_interval = "10ms"`, "too short"},
		{"max age below interval", minimalProvider + "refresh_interval = \"1h\"\nmax_token_age = \"30m\"", "must be longer than refresh_interval"},
		{"zero timeout", minimalProvider + `command_timeout = "0s"`, "command_timeout must be positive"},
		{"PATH in env", minimalProvider + `env = { PATH = "/x" }`, "top-level path setting"},
		{"env also unset", minimalProvider + "unset_env = [\"A\"]\nenv = { A = \"1\" }", "A is also in unset_env"},
		{"bad unset_env", minimalProvider + `unset_env = ["A=B"]`, "not an environment variable name"},
		{"stub without slash", minimalProvider + "[[provider.stub]]\nhost = \"oauth2.example.com\"\npath = \"token\"\n", "must start with /"},
		{"stub bad host", minimalProvider + "[[provider.stub]]\nhost = \"*\"\npath = \"/token\"\n", "stub #1"},
		{"duplicate names", minimalProvider + strings.Replace(strings.Replace(minimalProvider, `"ph"`, `"ph2"`, 1), `"example.com"`, `"other.example"`, 1), "the name is used by another provider"},
		{"shared placeholder", minimalProvider + strings.Replace(strings.Replace(minimalProvider, `"p"`, `"q"`, 1), `"example.com"`, `"other.example"`, 1), `the placeholder is also used by provider "p"`},
		{"same host in two providers", minimalProvider + strings.Replace(strings.Replace(minimalProvider, `"p"`, `"q"`, 1), `"ph"`, `"ph2"`, 1), `providers "p" and "q" both claim hosts matching example.com and example.com`},
		{"wildcard overlaps exact host", strings.Replace(minimalProvider, `["example.com"]`, `["*.googleapis.com"]`, 1) +
			strings.Replace(strings.Replace(strings.Replace(minimalProvider, `"p"`, `"q"`, 1), `"ph"`, `"ph2"`, 1), `["example.com"]`, `["storage.googleapis.com"]`, 1),
			"both claim hosts matching *.googleapis.com and storage.googleapis.com"},
		{"duplicate stub", minimalProvider + "[[provider.stub]]\nhost = \"oauth2.example.com\"\npath = \"/token\"\n" +
			strings.Replace(strings.Replace(strings.Replace(minimalProvider, `"p"`, `"q"`, 1), `"ph"`, `"ph2"`, 1), `"example.com"`, `"other.example"`, 1) +
			"[[provider.stub]]\nhost = \"oauth2.example.com\"\npath = \"/token\"\n", "stub oauth2.example.com/token is also declared by provider \"p\""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.doc), "/cfg/config.toml")
			if err == nil {
				t.Fatalf("expected an error containing %q", tt.want)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v\nwant it to contain %q", err, tt.want)
			}
		})
	}
}

func TestParseReportsEveryError(t *testing.T) {
	_, err := Parse([]byte(`
log_level = "loud"
[[provider]]
name = "a"
command = ["x"]
placeholder = "a:b"
hosts = ["*"]
schemes = ["digest"]
`), "/cfg/config.toml")
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, want := range []string{"log_level", "placeholder", `host "*"`, "digest"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q:\n%v", want, err)
		}
	}
}

func TestDefaultPath(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "/xdg")
	if p, err := DefaultPath(); err != nil || p != "/xdg/ets-iron/config.toml" {
		t.Errorf("with XDG_CONFIG_HOME: %q, %v", p, err)
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, xdg := range []string{"", "relative/dir"} {
		t.Setenv("XDG_CONFIG_HOME", xdg)
		if p, err := DefaultPath(); err != nil || p != filepath.Join(home, ".config", "ets-iron", "config.toml") {
			t.Errorf("XDG_CONFIG_HOME=%q: %q, %v", xdg, p, err)
		}
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)

	_, err := Load("")
	if err == nil || !strings.Contains(err.Error(), "no config file at "+filepath.Join(dir, "ets-iron", "config.toml")) {
		t.Fatalf("missing default config: %v", err)
	}

	path := filepath.Join(dir, "custom.toml")
	if err := os.WriteFile(path, []byte(contractExample), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	cfg, err := Load("custom.toml")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.File != path {
		t.Errorf("File = %q, want the absolute path %q", cfg.File, path)
	}
}
