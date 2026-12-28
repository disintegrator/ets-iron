package daemon

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/disintegrator/ets-iron/internal/config"
	"github.com/disintegrator/ets-iron/internal/server"
)

func TestApplyKeepsUnchangedSources(t *testing.T) {
	doc := `
providers: {
	a: {placeholder: "a", hosts: ["a.example.com"], source: file: "/a"}
	b: {placeholder: "b", hosts: ["b.example.com"], source: file: "/b"}
}
`
	load := func(doc string) *config.Config {
		cfg, err := config.Parse([]byte(doc), "/c.cue")
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	d, err := New(load(doc), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d.ctx = ctx
	a, b := d.sources["a"], d.sources["b"]

	// New hosts and a new profile do not touch the tokens; a new file does.
	edited := strings.Replace(strings.Replace(doc, `"a.example.com"`, `"a2.example.com"`, 1), `"/b"`, `"/b2"`, 1)
	if err := d.Apply(load(edited + "profiles: x: a: {}\n")); err != nil {
		t.Fatal(err)
	}
	if d.sources["a"] != a {
		t.Error("the unchanged source was replaced")
	}
	if d.sources["b"] == b || d.sources["b"].stop == nil {
		t.Error("the changed source was not replaced and started")
	}
	b = d.sources["b"]
	if err := d.Apply(load("providers: b: {placeholder: \"b\", hosts: [\"b.example.com\"], source: file: \"/b2\"}\n")); err != nil {
		t.Fatal(err)
	}
	if len(d.sources) != 1 || d.sources["b"] != b {
		t.Errorf("sources after removing one: %v", d.sources)
	}
}

func TestWatch(t *testing.T) {
	f := newFixture(t)
	path := filepath.Join(f.dir, "config.cue")
	write := func(doc string) {
		if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	doc := string(f.cfg.Source)
	write(doc)
	d, client := f.serveDaemon(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { d.Watch(ctx, 10*time.Millisecond, nil, func(*config.Config) {}); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	outcome := func() string {
		return send(t, client, "GET", "api.github.com", "/user", "token __secret_github_token").GetAnnotations()[server.AnnotationOutcome]
	}
	eventually := func(what, want string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for outcome() != want {
			if time.Now().After(deadline) {
				t.Fatalf("%s: outcome %s, want %s", what, outcome(), want)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	const denied = server.OutcomeRejected + server.ReasonNotGranted
	eventually("at first", server.OutcomeInjected)
	write(doc + "profiles: none: {}\n")
	eventually("with an empty profile", denied)

	// Neither a broken file nor a missing one opens anything up.
	write("providers: {")
	time.Sleep(50 * time.Millisecond)
	eventually("with a broken file", denied)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	eventually("without the file", denied)
	write(doc)
	eventually("once it is back", server.OutcomeInjected)
}
