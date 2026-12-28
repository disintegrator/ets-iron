package daemon

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	transformv1 "github.com/disintegrator/ets-iron/gen/transform/v1"
	"github.com/disintegrator/ets-iron/internal/config"
	"github.com/disintegrator/ets-iron/internal/listen"
	"github.com/disintegrator/ets-iron/internal/server"
)

// fixture is a config with two fake CLIs: "fakegh" prints the token in
// gh.token, and "fakegcloud" prints the one in gcloud.token but fails, like a
// logged-out gcloud, while that file does not exist. Both live in a directory
// that only the config's path names.
type fixture struct {
	dir    string
	socket string
	cfg    *config.Config
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("unix sockets and shell scripts")
	}
	// Unix socket paths are short; t.TempDir() can be too long on macOS.
	dir, err := os.MkdirTemp("", "ets")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("fakegh", `[ -z "$GH_TOKEN" ] || { echo "GH_TOKEN leaked into the command" >&2; exit 1; }; cat "`+dir+`/gh.token"`)
	write("fakegcloud", `echo "WARNING: This command is using service account impersonation." >&2
if [ ! -f "`+dir+`/gcloud.token" ]; then
  echo "ERROR: (gcloud.auth.print-access-token) You do not currently have an active account selected." >&2
  exit 1
fi
cat "`+dir+`/gcloud.token"`)

	f := &fixture{dir: dir, socket: filepath.Join(dir, "s", "t.sock")}
	f.setToken(t, "gh", "gho_first")
	doc := `
listen: "unix://` + f.socket + `"
path: ["` + bin + `"]
providers: {
	github: {
		source: {command: ["fakegh"], unset_env: ["GH_TOKEN"]}
		placeholder: "__secret_github_token"
		hosts: ["api.github.com", "github.com"]
		schemes: ["bearer", "token", "basic"]
		refresh_interval: "1s"
		max_token_age:    "1h"
	}
	gcloud: {
		source: command: ["fakegcloud", "auth", "print-access-token"]
		placeholder: "__secret_gcloud_token"
		hosts: ["*.googleapis.com"]
		refresh_interval: "1s"
		max_token_age:    "1h"
		stubs: [{host: "oauth2.googleapis.com", path: "/token"}]
	}
}
`
	cfg, err := config.Parse([]byte(doc), filepath.Join(dir, "config.cue"))
	if err != nil {
		t.Fatal(err)
	}
	f.cfg = cfg
	// The sandbox's placeholder must not reach the fake gh.
	t.Setenv("GH_TOKEN", "__secret_github_token")
	return f
}

func (f *fixture) setToken(t *testing.T, provider, token string) {
	t.Helper()
	tmp := filepath.Join(f.dir, provider+".token.tmp")
	if err := os.WriteFile(tmp, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(f.dir, provider+".token")); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) serve(t *testing.T) transformv1.TransformServiceClient {
	t.Helper()
	_, client := f.serveDaemon(t)
	return client
}

func (f *fixture) serveDaemon(t *testing.T) (*Daemon, transformv1.TransformServiceClient) {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	d, err := New(f.cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	lis, opts, err := Listen(f.cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Serve(ctx, lis, opts...) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})

	target, err := listen.DialTarget(f.cfg.Listen)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return d, transformv1.NewTransformServiceClient(conn)
}

func send(t *testing.T, client transformv1.TransformServiceClient, method, host, path, auth string) *transformv1.TransformRequestResponse {
	t.Helper()
	req := &transformv1.HttpRequest{Method: method, Url: "https://" + host + path, Host: host}
	if auth != "" {
		req.Headers = map[string]*transformv1.HeaderValues{"Authorization": {Values: []string{auth}}}
	}
	// iron-proxy reports the TLS server name of a request it intercepted.
	resp, err := client.TransformRequest(context.Background(), &transformv1.TransformRequestRequest{
		Context: &transformv1.TransformContext{Sni: host},
		Request: req,
	})
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func swapped(resp *transformv1.TransformRequestResponse) string {
	if v := resp.GetModifiedRequest().GetHeaders()["Authorization"].GetValues(); len(v) == 1 {
		return v[0]
	}
	return ""
}

func TestServeEndToEnd(t *testing.T) {
	f := newFixture(t)
	client := f.serve(t)

	if fi, err := os.Stat(f.socket); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket: %v, %v", fi, err)
	}

	// github swaps, even though gcloud is logged out.
	if got := swapped(send(t, client, "GET", "api.github.com", "/user", "token __secret_github_token")); got != "token gho_first" {
		t.Fatalf("github swap = %q", got)
	}

	// gcloud is logged out: 503, and the service keeps running.
	resp := send(t, client, "GET", "storage.googleapis.com", "/b", "Bearer __secret_gcloud_token")
	if resp.GetResponse().GetStatusCode() != 503 || !strings.Contains(resp.GetAnnotations()[server.AnnotationError], "active account") {
		t.Fatalf("logged-out gcloud = %v", resp)
	}

	// The stub answers whether or not gcloud is logged in.
	resp = send(t, client, "POST", "oauth2.googleapis.com", "/token", "")
	if resp.GetResponse().GetStatusCode() != 200 || !strings.Contains(string(resp.GetResponse().GetBody()), `"access_token":"__secret_gcloud_token"`) {
		t.Fatalf("stub = %v", resp)
	}

	// A foreign credential is refused.
	resp = send(t, client, "GET", "bigquery.googleapis.com", "/q", "Bearer ya29.smuggled")
	if resp.GetResponse().GetStatusCode() != 403 {
		t.Fatalf("foreign credential = %v", resp)
	}

	// The user logs in: gcloud recovers without a restart.
	f.setToken(t, "gcloud", "ya29.loggedin")
	deadline := time.Now().Add(10 * time.Second)
	for {
		got := swapped(send(t, client, "GET", "storage.googleapis.com", "/b", "Bearer __secret_gcloud_token"))
		if got == "Bearer ya29.loggedin" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("gcloud did not recover; last swap %q", got)
		}
		time.Sleep(50 * time.Millisecond)
	}

	// gh rotates its token: the new one is used on the next tick.
	f.setToken(t, "gh", "gho_second")
	for {
		if got := swapped(send(t, client, "GET", "github.com", "/x.git", "Bearer __secret_github_token")); got == "Bearer gho_second" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("github token did not rotate")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestServeRefusesPlaceholderAsToken(t *testing.T) {
	f := newFixture(t)
	// A gh that prints the placeholder, as one reading GH_TOKEN would.
	f.setToken(t, "gh", "__secret_github_token")
	client := f.serve(t)
	resp := send(t, client, "GET", "api.github.com", "/user", "token __secret_github_token")
	if resp.GetResponse().GetStatusCode() != 503 || !strings.Contains(resp.GetAnnotations()[server.AnnotationError], "unset_env") {
		t.Fatalf("response = %v", resp)
	}
}

func TestServeMissingCommandRecovers(t *testing.T) {
	f := newFixture(t)
	f.cfg.Providers[1].Source.Command = []string{"notinstalledyet"}
	client := f.serve(t)

	resp := send(t, client, "GET", "storage.googleapis.com", "/b", "Bearer __secret_gcloud_token")
	errText := resp.GetAnnotations()[server.AnnotationError]
	if resp.GetResponse().GetStatusCode() != 503 || !strings.Contains(errText, `command "notinstalledyet" not found`) || !strings.Contains(errText, "path setting in") {
		t.Fatalf("response = %v", resp)
	}

	// Installing it later is enough.
	bin := filepath.Join(f.dir, "bin")
	if err := os.WriteFile(filepath.Join(bin, "notinstalledyet"), []byte("#!/bin/sh\necho ya29.installed\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for swapped(send(t, client, "GET", "storage.googleapis.com", "/b", "Bearer __secret_gcloud_token")) != "Bearer ya29.installed" {
		if time.Now().After(deadline) {
			t.Fatal("did not recover after the command was installed")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestListenRefusesUnsafeAddresses(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := &config.Config{Listen: "0.0.0.0:7443"}
	if _, _, err := Listen(cfg, log); err == nil || !strings.Contains(err.Error(), "without mTLS") {
		t.Errorf("non-loopback TCP without mTLS: %v", err)
	}
	cfg = &config.Config{Listen: "unix:///tmp/x.sock", TLSCert: "/c", TLSKey: "/k"}
	if _, _, err := Listen(cfg, log); err == nil {
		t.Error("TLS on a unix socket must be refused")
	}
	cfg = &config.Config{Listen: "127.0.0.1:0"}
	lis, _, err := Listen(cfg, log)
	if err != nil {
		t.Fatalf("loopback TCP: %v", err)
	}
	_ = lis.Close()
}

func TestServeOtherSources(t *testing.T) {
	f := newFixture(t)
	t.Setenv("ETS_TEST_KEY", "sk-fromenv")
	soon := time.Now().Add(1500 * time.Millisecond).Truncate(time.Second).Add(time.Second)
	f.setToken(t, "json", `{"token":"T-one","expires":"`+soon.UTC().Format(time.RFC3339)+`"}`)
	cfg, err := config.Parse([]byte(`
listen: "unix://`+f.socket+`"
providers: {
	key: {placeholder: "k", hosts: ["a.example.com"], headers: ["x-api-key"], source: env: "ETS_TEST_KEY"}
	file: {
		placeholder: "f"
		hosts: ["b.example.com"]
		source: {file: "`+f.dir+`/json.token", json: {token: "token", expiry: "expires"}}
	}
}
`), "/c.cue")
	if err != nil {
		t.Fatal(err)
	}
	f.cfg = cfg
	client := f.serve(t)

	resp, err := client.TransformRequest(context.Background(), &transformv1.TransformRequestRequest{
		Context: &transformv1.TransformContext{Sni: "a.example.com"},
		Request: &transformv1.HttpRequest{Method: "GET", Url: "https://a.example.com/", Host: "a.example.com",
			Headers: map[string]*transformv1.HeaderValues{"X-Api-Key": {Values: []string{"k"}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := resp.GetModifiedRequest().GetHeaders()["X-Api-Key"].GetValues(); len(got) != 1 || got[0] != "sk-fromenv" {
		t.Errorf("x-api-key = %v", got)
	}

	if got := swapped(send(t, client, "GET", "b.example.com", "/", "Bearer f")); got != "Bearer T-one" {
		t.Fatalf("file token = %q", got)
	}
	time.Sleep(time.Until(soon) + 50*time.Millisecond)
	resp = send(t, client, "GET", "b.example.com", "/", "Bearer f")
	if resp.GetResponse().GetStatusCode() != 503 || !strings.Contains(resp.GetAnnotations()[server.AnnotationError], "expired") {
		t.Errorf("after the expiry: %v", resp)
	}
}
