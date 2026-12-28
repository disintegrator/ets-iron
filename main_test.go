package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/disintegrator/ets-iron/internal/config"
	"github.com/disintegrator/ets-iron/internal/daemon"
	"github.com/disintegrator/ets-iron/internal/rewrite"
)

// statusFixture writes a config with a fake gh that works and a fake gcloud
// that is logged out until loginGcloud, and serves it.
type statusFixture struct {
	dir, config, socket string
}

func newStatusFixture(t *testing.T) *statusFixture {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("unix sockets and shell scripts")
	}
	dir, err := os.MkdirTemp("", "ets")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	f := &statusFixture{dir: dir, config: filepath.Join(dir, "config.cue"), socket: filepath.Join(dir, "t.sock")}
	writeFile(t, filepath.Join(dir, "fakegh"), "#!/bin/sh\necho gho_fromfake\n", 0o755)
	writeFile(t, filepath.Join(dir, "fakegcloud"), "#!/bin/sh\n[ -f \""+dir+"/loggedin\" ] || { echo 'ERROR: (gcloud.auth.print-access-token) You do not currently have an active account selected.' >&2; exit 1; }\necho ya29.fromfake\n", 0o755)
	writeFile(t, f.config, `
listen: "unix://`+f.socket+`"
path: ["`+dir+`"]
providers: {
	github: {
		source: command: ["fakegh", "auth", "token"]
		placeholder: "__secret_github_token"
		hosts: ["api.github.com", "github.com"]
		schemes: ["token", "bearer"]
	}
	gcloud: {
		source: command: ["fakegcloud", "auth", "print-access-token"]
		placeholder: "__secret_gcloud_token"
		hosts: ["*.googleapis.com"]
		refresh_interval: "1s"
		stubs: [{host: "oauth2.googleapis.com", path: "/token"}]
	}
}
`, 0o600)
	return f
}

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func (f *statusFixture) serve(t *testing.T) {
	t.Helper()
	cfg, err := config.Load(f.config)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	d, err := daemon.New(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	lis, opts, err := daemon.Listen(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = d.Serve(ctx, lis, opts...); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
}

func runStatusTo(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := status(context.Background(), args, &out)
	return out.String(), err
}

func TestStatus(t *testing.T) {
	f := newStatusFixture(t)
	f.serve(t)

	// gcloud is logged out: status fails, says why and what to do, and still
	// reports what works.
	out, err := runStatusTo(t, "--config", f.config)
	if err == nil || err.Error() != "1 of 2 providers checked are not working" {
		t.Fatalf("status with gcloud logged out: %v\n%s", err, out)
	}
	for _, want := range []string{
		"ok    github: swaps its placeholder on api.github.com\n",
		"FAIL  gcloud: no token\n",
		"You do not currently have an active account selected.",
		"fix: make sure `fakegcloud auth print-access-token` prints a valid token",
		"ok    gcloud: answers oauth2.googleapis.com/token with its placeholder\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "gho_fromfake") {
		t.Errorf("status printed a token:\n%s", out)
	}

	// One provider at a time.
	if out, err := runStatusTo(t, "--config", f.config, "--provider", "github"); err != nil || strings.Contains(out, "gcloud") {
		t.Errorf("--provider github: %v\n%s", err, out)
	}
	if _, err := runStatusTo(t, "--config", f.config, "--provider", "gcloud"); err == nil {
		t.Error("--provider gcloud passed while logged out")
	}
	if _, err := runStatusTo(t, "--config", f.config, "--provider", "nope"); err == nil || !strings.Contains(err.Error(), "it has github, gcloud") {
		t.Errorf("unknown provider: %v", err)
	}

	// After logging in, it recovers without a restart.
	writeFile(t, filepath.Join(f.dir, "loggedin"), "", 0o600)
	deadline := time.Now().Add(10 * time.Second)
	for {
		out, err := runStatusTo(t, "--config", f.config)
		if err == nil {
			if !strings.Contains(out, "ok    gcloud: swaps its placeholder on googleapis.com\n") {
				t.Errorf("output:\n%s", out)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("status never passed: %v\n%s", err, out)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestStatusNotReachable(t *testing.T) {
	f := newStatusFixture(t)
	_, err := runStatusTo(t, "--config", f.config)
	if err == nil || !strings.Contains(err.Error(), "is not reachable") || !strings.Contains(err.Error(), "service install") {
		t.Fatalf("err = %v", err)
	}
}

func TestStatusDetectsADifferentConfig(t *testing.T) {
	f := newStatusFixture(t)
	f.serve(t) // without watching the file
	data, _ := os.ReadFile(f.config)
	writeFile(t, f.config, string(data)+"// edited\n", 0o600)
	out, err := runStatusTo(t, "--config", f.config)
	if err == nil || !strings.Contains(err.Error(), "different config") || !strings.Contains(out, "does not use "+f.config) {
		t.Fatalf("err = %v\n%s", err, out)
	}
}

// Through `serve`: an edit is picked up, a broken one is reported and leaves
// the service as it was.
func TestServeReloads(t *testing.T) {
	f := newStatusFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, []string{"serve", "--config", f.config}) }()
	t.Cleanup(func() { cancel(); <-done })
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := runStatusTo(t, "--config", f.config, "--provider", "github"); err == nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
	}

	data, _ := os.ReadFile(f.config)
	writeFile(t, f.config, string(data)+profilesDoc, 0o600)
	if out, err := runStatusTo(t, "--config", f.config); err != nil || !strings.Contains(out, "github (profile reader)") {
		t.Errorf("after adding profiles: %v\n%s", err, out)
	}

	good := f.config + ".good"
	writeFile(t, good, string(data)+profilesDoc, 0o600)
	writeFile(t, f.config, string(data)+"profiles: x: nope: {}\n", 0o600)
	time.Sleep(watchInterval + 500*time.Millisecond)
	if out, err := runStatusTo(t, "--config", good); err != nil {
		t.Errorf("a broken edit changed the running config: %v\n%s", err, out)
	}
	writeFile(t, f.config+".other", string(data), 0o600)
	if out, err := runStatusTo(t, "--config", f.config+".other"); err == nil || !strings.Contains(out, `there is no provider "nope"`) {
		t.Errorf("status does not say why the edit was not loaded: %v\n%s", err, out)
	}
}

func TestProbeHelpers(t *testing.T) {
	cfg, err := config.Parse([]byte(`
providers: w: {
	source: command: ["x"]
	placeholder: "ph"
	hosts: ["*.googleapis.com", "www.googleapis.example"]
}
`), "/c.cue")
	if err != nil {
		t.Fatal(err)
	}
	if got := probeHost(cfg.Providers[0]); got != "www.googleapis.example" {
		t.Errorf("probeHost prefers an exact host: %s", got)
	}
	cfg.Providers[0].Hosts = cfg.Providers[0].Hosts[:1]
	if got := probeHost(cfg.Providers[0]); got != "googleapis.com" {
		t.Errorf("probeHost of a wildcard: %s", got)
	}
	for scheme, want := range map[rewrite.Scheme]string{
		rewrite.Bearer: "Bearer ph",
		rewrite.Token:  "token ph",
		rewrite.Basic:  "Basic eC1hY2Nlc3MtdG9rZW46cGg=",
	} {
		if got := probeAuthorization(scheme, "ph"); got != want {
			t.Errorf("probeAuthorization(%s) = %s, want %s", scheme, got, want)
		}
	}
}

func TestServicePath(t *testing.T) {
	got := servicePath("/home/me/.local/share/mise/shims:relative:/usr/bin::/home/me/.local/share/mise/shims:/opt/homebrew/bin")
	want := "/home/me/.local/share/mise/shims:/usr/bin:/opt/homebrew/bin:/usr/local/bin:/bin:/usr/sbin:/sbin"
	if got != want {
		t.Errorf("servicePath = %s\nwant          %s", got, want)
	}
}

func TestServiceSpec(t *testing.T) {
	f := newStatusFixture(t)
	t.Setenv("PATH", "/usr/bin:/bin")
	var warn bytes.Buffer
	spec, cfgPath, err := serviceSpec([]string{"--config", f.config, "--exe", "/opt/ets-iron/ets-iron"}, &warn)
	if err != nil {
		t.Fatal(err)
	}
	if cfgPath != f.config {
		t.Errorf("config path = %s", cfgPath)
	}
	if got := strings.Join(spec.Command, " "); got != "/opt/ets-iron/ets-iron serve --config "+f.config {
		t.Errorf("command = %s", got)
	}
	if spec.Path != "/usr/bin:/bin:/usr/local/bin:/usr/sbin:/sbin" {
		t.Errorf("path = %s", spec.Path)
	}
	// The fake CLIs are found through the config's path setting.
	if warn.Len() != 0 {
		t.Errorf("unexpected warnings: %s", warn.String())
	}

	// A provider whose command is missing is a warning, not an error.
	data, _ := os.ReadFile(f.config)
	writeFile(t, f.config, strings.Replace(string(data), `"fakegcloud"`, `"gcloud-not-installed"`, 1), 0o600)
	warn.Reset()
	if _, _, err := serviceSpec([]string{"--config", f.config}, &warn); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(warn.String(), `provider "gcloud"`) || !strings.Contains(warn.String(), "gcloud-not-installed") || !strings.Contains(warn.String(), "recovers without a restart") {
		t.Errorf("warning = %s", warn.String())
	}

	// An invalid config is refused: the service would not start.
	writeFile(t, f.config, "providers: x: {}\n", 0o600)
	if _, _, err := serviceSpec([]string{"--config", f.config}, &warn); err == nil {
		t.Error("an invalid config was accepted")
	}
}

func TestRunCommands(t *testing.T) {
	if err := run(context.Background(), []string{"version"}); err != nil {
		t.Error(err)
	}
	if err := run(context.Background(), []string{"frobnicate"}); err == nil || !strings.Contains(err.Error(), "unknown command") {
		t.Errorf("unknown command: %v", err)
	}
	if err := run(context.Background(), []string{"serve", "--config", filepath.Join(t.TempDir(), "missing.cue")}); err == nil || !strings.Contains(err.Error(), "no config file at") {
		t.Errorf("serve with a missing config: %v", err)
	}
}

const profilesDoc = `
profiles: {
	reader: github: only: [{methods: ["GET"], paths: ["/repos/acme/*/pulls"]}]
	writer: github: {}
}
callers: vm: {addresses: ["100.64.0.11"], profile: "reader"}
`

func TestStatusWithProfiles(t *testing.T) {
	f := newStatusFixture(t)
	data, _ := os.ReadFile(f.config)
	writeFile(t, f.config, string(data)+profilesDoc, 0o600)
	f.serve(t)

	// The probe obeys the profile's limits.
	out, err := runStatusTo(t, "--config", f.config)
	if err != nil || !strings.Contains(out, "ok    github (profile reader): swaps") || !strings.Contains(out, "--    gcloud: not checked, no profile grants it") {
		t.Errorf("status: %v\n%s", err, out)
	}
	if out, err := runStatusTo(t, "--config", f.config, "--profile", "writer"); err != nil || !strings.Contains(out, "ok    github (profile writer)") || strings.Contains(out, "gcloud") {
		t.Errorf("--profile writer: %v\n%s", err, out)
	}
	if _, err := runStatusTo(t, "--config", f.config, "--profile", "nope"); err == nil || !strings.Contains(err.Error(), `no profile "nope"`) {
		t.Errorf("--profile nope: %v", err)
	}
	if _, err := runStatusTo(t, "--config", f.config, "--profile", "writer", "--provider", "gcloud"); err == nil {
		t.Error("a provider the profile does not grant passed")
	}
}

func TestConfigCheck(t *testing.T) {
	f := newStatusFixture(t)
	var out bytes.Buffer
	if err := runConfig([]string{"check", "--config", f.config}, &out); err != nil || !strings.Contains(out.String(), "no profiles: every caller can use every provider") {
		t.Errorf("without profiles: %v\n%s", err, out.String())
	}
	data, _ := os.ReadFile(f.config)
	writeFile(t, f.config, string(data)+profilesDoc, 0o600)
	out.Reset()
	if err := runConfig([]string{"check", "--config", f.config}, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"command: fakegh auth token\n",
		"profile reader\n  caller vm (100.64.0.11)\n  can use github for only\n    GET on /repos/acme/*/pulls\n",
		"profile writer\n  no caller has it\n  can use github for every request\n",
		"every other caller can use nothing\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	writeFile(t, f.config, "providers: {}\n", 0o600)
	if err := runConfig([]string{"check", "--config", f.config}, &out); err == nil {
		t.Error("an invalid config passed")
	}
}

func TestConfigSchema(t *testing.T) {
	var out bytes.Buffer
	if err := runConfig([]string{"schema"}, &out); err != nil || out.String() != config.Schema() || !strings.Contains(out.String(), "#Config: {") {
		t.Errorf("schema: %v\n%s", err, out.String())
	}
}

func TestStatusCallersByTag(t *testing.T) {
	f := newStatusFixture(t)
	t.Setenv("PATH", f.dir+":/bin:/usr/bin")
	tailnet := func(ciTags string) {
		writeFile(t, filepath.Join(f.dir, "tailscale"), `#!/bin/sh
echo '{"BackendState":"Running","CurrentTailnet":{"MagicDNSSuffix":"t.ts.net"},"Peer":{
"a":{"DNSName":"vm1.t.ts.net.","TailscaleIPs":["100.64.0.1"],"Tags":["tag:vm"]},
"b":{"DNSName":"vm2.t.ts.net.","TailscaleIPs":["100.64.0.2"],"Tags":["tag:vm"]},
"c":{"DNSName":"ci.t.ts.net.","TailscaleIPs":["100.64.0.3"],"Tags":[`+ciTags+`]}}}'
`, 0o755)
	}
	data, _ := os.ReadFile(f.config)
	writeFile(t, f.config, string(data)+`
profiles: {all: github: {}, few: github: only: [{methods: ["GET"]}]}
callers: {
	vms: {tailscale: tags: ["tag:vm"], profile: "all"}
	ci: {tailscale: tags: ["tag:ci"], profile: "few"}
	one: {addresses: ["100.64.0.2"], profile: "few"}
}
`, 0o600)

	t.Run("matched", func(t *testing.T) {
		tailnet(`"tag:x"`)
		f.serve(t)
		out, err := runStatusTo(t, "--config", f.config)
		if err != nil || !strings.Contains(out, "ok    caller vms (profile all): vm1\n") || !strings.Contains(out, "--    caller ci: no machine in the tailnet has tag:ci\n") {
			t.Errorf("status: %v\n%s", err, out)
		}
	})
	t.Run("two callers", func(t *testing.T) {
		tailnet(`"tag:vm","tag:ci"`)
		f.serve(t)
		if out, err := runStatusTo(t, "--config", f.config); err == nil || !strings.Contains(out, "FAIL  ci: its tags match several callers") {
			t.Errorf("status: %v\n%s", err, out)
		}
	})
	t.Run("tailscale down", func(t *testing.T) {
		writeFile(t, filepath.Join(f.dir, "tailscale"), "#!/bin/sh\necho 'is Tailscale running?' >&2; exit 1\n", 0o755)
		f.serve(t)
		if out, err := runStatusTo(t, "--config", f.config); err == nil || !strings.Contains(out, "FAIL  tailscale: tailscale status: is Tailscale running?") {
			t.Errorf("status: %v\n%s", err, out)
		}
	})
}
