// Package tailnet says which Tailscale tags a machine has, from its address.
// It asks the tailscale command for the whole tailnet at once and keeps the
// answer, refreshed in the background, so that requests rarely wait for it.
package tailnet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// RefreshInterval is how often the tailnet is read again. It bounds how
	// long a machine keeps the access of a tag that was taken from it.
	RefreshInterval = 30 * time.Second
	// maxAge is how long the last answer is used while tailscale fails.
	maxAge = 5 * time.Minute
	// minGap limits how often requests can cause a lookup: from addresses
	// that are not in the tailnet, or while tailscale fails.
	minGap = 2 * time.Second
	// timeout bounds one lookup, and so how long a request waits.
	timeout = 3 * time.Second
	// maxOutput is far more than the largest tailnets give.
	maxOutput = 64 << 20
)

// Machine is a node of the tailnet.
type Machine struct {
	Name      string
	Addresses []netip.Addr
	Tags      []string
}

// Tailnet keeps a snapshot of the machines in the tailnet.
type Tailnet struct {
	read func(context.Context) ([]Machine, error)
	now  func() time.Time
	log  *slog.Logger

	refreshing sync.Mutex // one lookup at a time

	mu       sync.Mutex // guards the fields below
	machines []Machine
	byAddr   map[netip.Addr]*Machine
	taken    time.Time // of the snapshot
	tried    time.Time // of the last lookup, successful or not
	err      error     // of the last lookup
}

// New returns a Tailnet that uses the tailscale command. Run keeps it fresh.
func New(log *slog.Logger) *Tailnet { return newWith(readStatus, log) }

func newWith(read func(context.Context) ([]Machine, error), log *slog.Logger) *Tailnet {
	return &Tailnet{read: read, now: time.Now, log: log}
}

// Run refreshes the snapshot until ctx is done.
func (t *Tailnet) Run(ctx context.Context) {
	tick := time.NewTicker(RefreshInterval)
	defer tick.Stop()
	for {
		t.refresh(ctx, t.now())
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// Tags returns the tags of the machine with an address; none for an address
// that is not in the tailnet. An error means that it could not be found out.
func (t *Tailnet) Tags(addr netip.Addr) ([]string, error) {
	asked := t.now()
	if m, fresh, _ := t.lookup(addr); m != nil && fresh {
		return m.Tags, nil
	}
	// A machine may have joined since the snapshot. The lookup is not tied to
	// the request: others may be waiting for the same one.
	t.refresh(context.Background(), asked)
	m, fresh, err := t.lookup(addr)
	switch {
	case !fresh || (m == nil && err != nil):
		// Not knowing a machine is not the same as knowing it has no tags.
		if err == nil {
			err = errors.New("no answer yet")
		}
		return nil, fmt.Errorf("asking tailscale which machine %s is: %w", addr, err)
	case m == nil:
		return nil, nil
	}
	return m.Tags, nil
}

// lookup finds a machine in the snapshot, and says whether the snapshot is
// recent enough to go by.
func (t *Tailnet) lookup(addr netip.Addr) (m *Machine, fresh bool, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.byAddr[addr], !t.taken.IsZero() && t.now().Sub(t.taken) <= maxAge, t.err
}

// Machines returns the snapshot, and the error of the last lookup.
func (t *Tailnet) Machines() ([]Machine, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.machines, t.err
}

// refresh takes a snapshot, unless one was tried just before asked, or since.
func (t *Tailnet) refresh(ctx context.Context, asked time.Time) {
	t.refreshing.Lock()
	defer t.refreshing.Unlock()
	t.mu.Lock()
	recent := !t.tried.IsZero() && asked.Sub(t.tried) < minGap
	t.mu.Unlock()
	if recent {
		return
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	started := t.now()
	machines, err := t.read(ctx)
	if errors.Is(ctx.Err(), context.Canceled) {
		return // stopping
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	t.tried = t.now()
	if err != nil {
		if t.err == nil || t.err.Error() != err.Error() {
			t.log.Warn("could not ask tailscale for the machines in the tailnet; those known keep their access for a few minutes", "error", err)
		}
		t.err = err
		return
	}
	if t.err != nil {
		t.log.Info("tailscale answers again")
	}
	t.err = nil
	t.taken = started
	t.machines = machines
	t.byAddr = make(map[netip.Addr]*Machine)
	for i := range machines {
		for _, a := range machines[i].Addresses {
			t.byAddr[a] = &machines[i]
		}
	}
}

// places are where tailscale is looked for after PATH, which is minimal for a
// service.
var places = []string{
	"/usr/local/bin/tailscale", "/opt/homebrew/bin/tailscale", "/usr/bin/tailscale",
	"/Applications/Tailscale.app/Contents/MacOS/Tailscale",
}

func command() (string, error) {
	if p, err := exec.LookPath("tailscale"); err == nil && filepath.IsAbs(p) {
		return p, nil
	}
	for _, p := range places {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", errors.New("the tailscale command is not installed")
}

func readStatus(ctx context.Context) ([]Machine, error) {
	exe, err := command()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, exe, "status", "--json")
	cmd.WaitDelay = time.Second
	stdout, stderr := &limited{max: maxOutput}, &limited{max: 4 << 10}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Run(); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("tailscale status did not answer within %s", timeout)
		}
		if msg, _, _ := strings.Cut(strings.TrimSpace(stderr.String()), "\n"); msg != "" {
			return nil, fmt.Errorf("tailscale status: %s", msg)
		}
		return nil, fmt.Errorf("tailscale status: %w", err)
	}
	return parseStatus(stdout.Bytes())
}

type node struct {
	DNSName      string
	TailscaleIPs []netip.Addr
	Tags         []string
}

func parseStatus(data []byte) ([]Machine, error) {
	var s struct {
		BackendState   string
		CurrentTailnet *struct{ MagicDNSSuffix string }
		Self           *node
		Peer           map[string]*node
	}
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, errors.New("tailscale status gave something that is not the JSON expected")
	}
	if s.BackendState != "Running" {
		return nil, fmt.Errorf("tailscale is not connected (%s)", s.BackendState)
	}
	if s.CurrentTailnet == nil || s.CurrentTailnet.MagicDNSSuffix == "" {
		return nil, errors.New("tailscale status does not name the tailnet")
	}
	// A machine shared from another tailnet has a name in that one. Its tags
	// would be that tailnet's to give, so it is left out.
	suffix := "." + strings.ToLower(s.CurrentTailnet.MagicDNSSuffix)
	nodes := []*node{s.Self}
	for _, p := range s.Peer {
		nodes = append(nodes, p)
	}
	var out []Machine
	for _, n := range nodes {
		if n == nil {
			continue
		}
		name, ours := strings.CutSuffix(strings.ToLower(strings.TrimSuffix(n.DNSName, ".")), suffix)
		if ours {
			out = append(out, Machine{Name: name, Addresses: n.TailscaleIPs, Tags: n.Tags})
		}
	}
	return out, nil
}

// limited is a buffer that refuses to grow past max.
type limited struct {
	bytes.Buffer
	max int
}

func (l *limited) Write(p []byte) (int, error) {
	if l.Len()+len(p) > l.max {
		return 0, errors.New("too much output")
	}
	return l.Buffer.Write(p)
}
