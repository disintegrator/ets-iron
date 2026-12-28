package token

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

type fakeFetch struct {
	mu    sync.Mutex
	token string
	err   error
	exp   time.Time
	calls int
	gate  chan struct{} // when set, each fetch waits for a value
}

func (f *fakeFetch) fetch(ctx context.Context) (Fetched, error) {
	f.mu.Lock()
	gate := f.gate
	f.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return Fetched{}, ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return Fetched{Token: f.token, Expiry: f.exp}, f.err
}

func (f *fakeFetch) set(token string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.token, f.err = token, err
}

func (f *fakeFetch) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting until %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func run(t *testing.T, s *Source) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
}

func TestSourceKeepsLastGoodTokenUntilMaxAge(t *testing.T) {
	f := &fakeFetch{token: "gho_one"}
	s := NewSource(f.fetch, time.Minute, 8*time.Hour, quiet())
	now := time.Unix(1_000_000, 0)
	s.now = func() time.Time { return now }
	s.waitLimit = time.Millisecond
	ctx := context.Background()

	if _, err := s.Token(ctx); err == nil {
		t.Fatal("expected an error before the first fetch")
	}
	if err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if tok, err := s.Token(ctx); err != nil || tok != "gho_one" {
		t.Fatalf("Token() = %q, %v", tok, err)
	}

	// A failed refresh keeps the last good token.
	f.set("", errors.New("gh is logged out"))
	now = now.Add(7 * time.Hour)
	if err := s.Refresh(ctx); err == nil {
		t.Fatal("expected the refresh to fail")
	}
	if tok, err := s.Token(ctx); err != nil || tok != "gho_one" {
		t.Fatalf("Token() after failed refresh = %q, %v", tok, err)
	}
	if s.LastError() != "gh is logged out" {
		t.Errorf("LastError() = %q", s.LastError())
	}

	// ...but not forever, and the error says why.
	now = now.Add(2 * time.Hour)
	_, err := s.Token(ctx)
	if err == nil || !strings.Contains(err.Error(), "max_token_age") || !strings.Contains(err.Error(), "gh is logged out") {
		t.Fatalf("Token() for a stale token = %v", err)
	}
	if tok, ok := s.Cached(); !ok || tok != "gho_one" {
		t.Errorf("Cached() = %q, %v; it ignores age", tok, ok)
	}

	// A later success makes it healthy again.
	f.set("gho_two", nil)
	if err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if tok, err := s.Token(ctx); err != nil || tok != "gho_two" {
		t.Fatalf("Token() after recovery = %q, %v", tok, err)
	}
	if s.LastError() != "" {
		t.Errorf("LastError() after success = %q", s.LastError())
	}
}

func TestSourceRunRefreshesOnTick(t *testing.T) {
	f := &fakeFetch{token: "gho_one"}
	s := NewSource(f.fetch, 5*time.Millisecond, time.Hour, quiet())
	run(t, s)
	eventually(t, "the first token is fetched", func() bool { tok, _ := s.Cached(); return tok == "gho_one" })
	f.set("gho_two", nil)
	eventually(t, "the token is refreshed in the background", func() bool { tok, _ := s.Cached(); return tok == "gho_two" })
}

// A provider that is logged out when the service starts must not stop the
// service, and must recover by itself once the user logs in.
func TestSourceStartsLoggedOutAndRecoversOnTick(t *testing.T) {
	f := &fakeFetch{err: errors.New("You do not currently have an active account selected.")}
	s := NewSource(f.fetch, 5*time.Millisecond, time.Hour, quiet())
	s.waitLimit = time.Millisecond
	run(t, s)

	eventually(t, "a few fetches fail", func() bool { return f.count() >= 3 })
	_, err := s.Token(context.Background())
	if err == nil || !strings.Contains(err.Error(), "no token fetched yet") || !strings.Contains(err.Error(), "active account") {
		t.Fatalf("Token() while logged out = %v", err)
	}

	f.set("ya29.fresh", nil)
	eventually(t, "the source recovers", func() bool {
		tok, err := s.Token(context.Background())
		return err == nil && tok == "ya29.fresh"
	})
}

// A request that finds no token sets off a fetch and waits for it, so the
// first request after logging in is served even with an hourly tick.
func TestSourceTokenFetchesWhenUnavailable(t *testing.T) {
	f := &fakeFetch{err: errors.New("logged out")}
	s := NewSource(f.fetch, time.Hour, 8*time.Hour, quiet())
	s.minGap = 0
	run(t, s)
	eventually(t, "the first fetch fails", func() bool { return f.count() == 1 })

	f.set("gho_new", nil)
	tok, err := s.Token(context.Background())
	if err != nil || tok != "gho_new" {
		t.Fatalf("Token() = %q, %v; want the token from the fetch it set off", tok, err)
	}
	if f.count() != 2 {
		t.Errorf("fetches = %d, want 2", f.count())
	}
}

// Within minGap of the last fetch, a request without a token gets an
// immediate error, and the retry it asked for is deferred, not dropped.
func TestSourceEarlyRefreshIsDeferredNotDropped(t *testing.T) {
	f := &fakeFetch{err: errors.New("logged out")}
	s := NewSource(f.fetch, time.Hour, 8*time.Hour, quiet())
	s.minGap = 200 * time.Millisecond
	run(t, s)
	eventually(t, "the first fetch fails", func() bool { return f.count() == 1 })

	f.set("gho_new", nil)
	start := time.Now()
	if _, err := s.Token(context.Background()); err == nil {
		t.Fatal("expected an immediate error within minGap")
	}
	if time.Since(start) > 150*time.Millisecond {
		t.Errorf("Token() waited %s inside minGap", time.Since(start))
	}
	eventually(t, "the deferred retry fetches the token", func() bool { tok, _ := s.Cached(); return tok == "gho_new" })
	if f.count() != 2 {
		t.Errorf("fetches = %d, want 2", f.count())
	}
}

// A deferred early refresh must not hold up the regular tick when the
// interval is shorter than minGap.
func TestSourceDeferredRefreshDoesNotDelayTick(t *testing.T) {
	f := &fakeFetch{err: errors.New("logged out")}
	s := NewSource(f.fetch, 20*time.Millisecond, time.Hour, quiet())
	s.minGap = time.Hour
	s.waitLimit = time.Millisecond
	run(t, s)
	eventually(t, "the first fetch fails", func() bool { return f.count() == 1 })
	_, _ = s.Token(context.Background()) // schedules a retry an hour out
	f.set("gho_new", nil)
	eventually(t, "the tick fetches the token", func() bool { tok, _ := s.Cached(); return tok == "gho_new" })
}

func TestSourceTokenWaitsForFirstFetch(t *testing.T) {
	f := &fakeFetch{token: "gho_slow", gate: make(chan struct{})}
	s := NewSource(f.fetch, time.Hour, time.Hour, quiet())
	run(t, s)

	got := make(chan string, 1)
	go func() {
		tok, _ := s.Token(context.Background())
		got <- tok
	}()
	select {
	case tok := <-got:
		t.Fatalf("Token() returned %q before the first fetch finished", tok)
	case <-time.After(20 * time.Millisecond):
	}
	f.gate <- struct{}{}
	if tok := <-got; tok != "gho_slow" {
		t.Fatalf("Token() = %q", tok)
	}
}

func TestSourceTokenWaitIsBounded(t *testing.T) {
	f := &fakeFetch{token: "gho_slow", gate: make(chan struct{})}
	s := NewSource(f.fetch, time.Hour, time.Hour, quiet())
	s.waitLimit = 10 * time.Millisecond
	run(t, s)
	if _, err := s.Token(context.Background()); err == nil || !strings.Contains(err.Error(), "no token fetched yet (still fetching the token after 10ms)") {
		t.Fatalf("Token() = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.waitLimit = time.Hour
	if _, err := s.Token(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Token() with a cancelled context = %v", err)
	}
}

func TestSourceReportRejected(t *testing.T) {
	f := &fakeFetch{token: "gho_one"}
	s := NewSource(f.fetch, time.Hour, time.Hour, quiet())
	if err := s.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}

	// A token that is not the cached one is ignored.
	s.ReportRejected("gho_other")
	if len(s.kick) != 0 {
		t.Fatal("unrelated token scheduled a refresh")
	}

	// The cached one schedules exactly one refresh, however often reported.
	s.ReportRejected("gho_one")
	s.ReportRejected("gho_one")
	if len(s.kick) != 1 {
		t.Fatalf("kick queue = %d, want 1", len(s.kick))
	}

	// Run acts on it without waiting for the hourly tick.
	s.minGap = 0
	f.set("gho_two", nil)
	run(t, s)
	eventually(t, "the rejected token is replaced", func() bool { tok, _ := s.Cached(); return tok == "gho_two" })
}

func TestSourceRedactsErrors(t *testing.T) {
	f := &fakeFetch{token: "opaque-current-token"}
	var logs bytes.Buffer
	s := NewSource(f.fetch, time.Hour, time.Hour, slog.New(slog.NewTextHandler(&logs, nil)))
	if err := s.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}

	// A failing command that echoes the cached token, or prints a new one.
	f.set("", errors.New("refresh failed for opaque-current-token, got ya29.newtokenvalue"))
	err := s.Refresh(context.Background())
	for _, text := range []string{err.Error(), s.LastError(), logs.String()} {
		if strings.Contains(text, "opaque-current-token") || strings.Contains(text, "ya29.newtokenvalue") {
			t.Errorf("token leaked: %s", text)
		}
	}
	if !strings.Contains(logs.String(), "could not fetch token") {
		t.Errorf("failure not logged: %s", logs.String())
	}
}

func TestSourceLogsTransitionsNotValues(t *testing.T) {
	f := &fakeFetch{token: "opaque-token-one"}
	var logs bytes.Buffer
	s := NewSource(f.fetch, time.Hour, time.Hour, slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	ctx := context.Background()

	_ = s.Refresh(ctx)
	f.set("", errors.New("logged out"))
	_ = s.Refresh(ctx)
	_ = s.Refresh(ctx) // the same failure again: logged at debug
	f.set("opaque-token-two", nil)
	_ = s.Refresh(ctx)

	out := logs.String()
	for _, want := range []string{"token fetched", "level=WARN msg=\"could not fetch token\"", "level=DEBUG msg=\"could not fetch token\"", "token fetched again after failures"} {
		if !strings.Contains(out, want) {
			t.Errorf("logs lack %q:\n%s", want, out)
		}
	}
	if strings.Count(out, "level=WARN") != 1 {
		t.Errorf("a repeated failure should not warn again:\n%s", out)
	}
	if strings.Contains(out, "opaque-token") {
		t.Errorf("a token value was logged:\n%s", out)
	}
}

func TestSourceExpiry(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	f := &fakeFetch{token: "one", exp: now.Add(10 * time.Minute)}
	s := NewSource(f.fetch, time.Hour, 8*time.Hour, quiet())
	s.now = func() time.Time { return now }
	s.waitLimit = time.Millisecond
	ctx := context.Background()
	if err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if got := s.next(); got != 9*time.Minute {
		t.Errorf("next fetch in %s, want a minute before the expiry", got)
	}

	// A failing source does not stretch the token's life.
	f.set("", errors.New("logged out"))
	now = now.Add(9*time.Minute + 50*time.Second)
	_ = s.Refresh(ctx)
	if tok, err := s.Token(ctx); err != nil || tok != "one" {
		t.Errorf("before the expiry: %q, %v", tok, err)
	}
	if got := s.next(); got != s.minGap {
		t.Errorf("next fetch in %s near the expiry, want %s", got, s.minGap)
	}
	now = now.Add(10 * time.Second)
	if _, err := s.Token(ctx); err == nil || !strings.Contains(err.Error(), "expired") || !strings.Contains(err.Error(), "logged out") {
		t.Errorf("at the expiry: %v", err)
	}
	if got := s.next(); got != time.Hour {
		t.Errorf("next fetch in %s after the expiry, want the interval", got)
	}

	// A token that arrives expired is not used.
	f.set("two", nil)
	if err := s.Refresh(ctx); err == nil || strings.Contains(err.Error(), "two") {
		t.Errorf("an expired token was accepted: %v", err)
	}
	f.exp = now.Add(2 * time.Hour)
	if err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if tok, err := s.Token(ctx); err != nil || tok != "two" {
		t.Errorf("after a new token: %q, %v", tok, err)
	}
	if got := s.next(); got != time.Hour {
		t.Errorf("next fetch in %s, want the interval", got)
	}
}

func TestSourceRunFetchesBeforeExpiry(t *testing.T) {
	f := &fakeFetch{token: "one", exp: time.Now().Add(expiryLead + 30*time.Millisecond)}
	s := NewSource(f.fetch, time.Hour, 8*time.Hour, quiet())
	s.minGap = time.Millisecond
	run(t, s)
	eventually(t, "the token is fetched again well before the hourly tick", func() bool { return f.count() >= 2 })
}
