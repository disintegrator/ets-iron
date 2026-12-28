package tailnet

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var (
	vm    = netip.MustParseAddr("100.64.0.1")
	other = netip.MustParseAddr("100.64.0.2")
)

type fake struct {
	mu    sync.Mutex
	list  []Machine
	err   error
	calls atomic.Int32
	now   time.Time
}

func (f *fake) read(context.Context) ([]Machine, error) {
	f.calls.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.list, f.err
}

func newFake() (*fake, *Tailnet) {
	f := &fake{now: time.Unix(1_000_000, 0), list: []Machine{{Name: "vm", Addresses: []netip.Addr{vm}, Tags: []string{"tag:a"}}}}
	t := newWith(f.read, slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.now = func() time.Time { return f.now }
	return f, t
}

func TestTags(t *testing.T) {
	f, n := newFake()
	tags := func(a netip.Addr) string {
		t.Helper()
		got, err := n.Tags(a)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(got, ",")
	}
	// The first request looks it up; the next ones do not.
	for range 3 {
		if got := tags(vm); got != "tag:a" {
			t.Fatalf("tags = %q", got)
		}
	}
	if f.calls.Load() != 1 {
		t.Errorf("lookups = %d, want 1", f.calls.Load())
	}

	// A stranger causes a lookup, but not one for every request.
	f.now = f.now.Add(minGap)
	for range 3 {
		if got := tags(other); got != "" {
			t.Errorf("tags of a stranger = %q", got)
		}
	}
	if f.calls.Load() != 2 {
		t.Errorf("lookups = %d, want 2", f.calls.Load())
	}

	// A machine that joins is found without waiting for the interval.
	f.list = append(f.list, Machine{Name: "new", Addresses: []netip.Addr{other}, Tags: []string{"tag:b"}})
	f.now = f.now.Add(minGap)
	if got := tags(other); got != "tag:b" {
		t.Errorf("tags of a new machine = %q", got)
	}

	// While tailscale fails, known machines keep working for a while only.
	f.err = errors.New("stopped")
	f.now = f.now.Add(maxAge)
	n.refresh(context.Background(), f.now)
	if got := tags(vm); got != "tag:a" {
		t.Errorf("tags during a failure = %q", got)
	}
	if got, err := n.Tags(netip.MustParseAddr("100.64.0.3")); err == nil {
		t.Errorf("an unknown machine during a failure has tags %v; that cannot be known", got)
	}
	f.now = f.now.Add(time.Second)
	if _, err := n.Tags(vm); err == nil || !strings.Contains(err.Error(), "stopped") {
		t.Errorf("a snapshot past its age was used: %v", err)
	}
	f.err = nil
	f.now = f.now.Add(minGap)
	if got := tags(vm); got != "tag:a" {
		t.Errorf("tags after recovery = %q", got)
	}
}

func TestConcurrentRequestsShareALookup(t *testing.T) {
	f, n := newFake()
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			if got, err := n.Tags(vm); err != nil || len(got) != 1 {
				t.Errorf("%v, %v", got, err)
			}
		})
	}
	wg.Wait()
	if f.calls.Load() != 1 {
		t.Errorf("lookups = %d, want 1", f.calls.Load())
	}
}

const status = `{
	"BackendState": "Running",
	"CurrentTailnet": {"MagicDNSSuffix": "tail1.ts.net"},
	"Self": {"DNSName": "mac.tail1.ts.net.", "TailscaleIPs": ["100.64.0.9", "fd7a::9"], "Tags": ["tag:gateway"]},
	"Peer": {
		"k1": {"HostName": "whatever", "DNSName": "vm.tail1.ts.net.", "TailscaleIPs": ["100.64.0.1"], "Tags": ["tag:a", "tag:b"]},
		"k2": {"DNSName": "laptop.tail1.ts.net.", "TailscaleIPs": ["100.64.0.3"]},
		"k3": {"DNSName": "shared.tail2.ts.net.", "TailscaleIPs": ["100.64.0.4"], "Tags": ["tag:a"]}
	}
}`

func TestParseStatus(t *testing.T) {
	machines, err := parseStatus([]byte(status))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, m := range machines {
		got[m.Name] = strings.Join(m.Tags, ",")
	}
	if len(got) != 3 || got["mac"] != "tag:gateway" || got["vm"] != "tag:a,tag:b" {
		t.Errorf("machines = %v", got)
	}
	if _, ok := got["shared"]; ok {
		t.Error("a machine of another tailnet was taken in")
	}
	for doc, want := range map[string]string{
		"nope":                       "not the JSON",
		`{"BackendState":"Stopped"}`: "not connected (Stopped)",
		`{"BackendState":"Running"}`: "does not name the tailnet",
	} {
		if _, err := parseStatus([]byte(doc)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", doc, err)
		}
	}
}

func TestReadStatus(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir+":/bin:/usr/bin")
	script := func(body string) {
		if err := os.WriteFile(filepath.Join(dir, "tailscale"), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	script("[ \"$*\" = 'status --json' ] && cat <<'X'\n" + status + "\nX")
	if m, err := readStatus(context.Background()); err != nil || len(m) != 3 {
		t.Errorf("%v, %v", m, err)
	}
	script("echo 'failed to connect to local tailscaled' >&2; exit 1")
	if _, err := readStatus(context.Background()); err == nil || !strings.Contains(err.Error(), "failed to connect") {
		t.Errorf("%v", err)
	}
	script("exec sleep 5")
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := readStatus(ctx); err == nil || !strings.Contains(err.Error(), "did not answer") {
		t.Errorf("%v", err)
	}
}
