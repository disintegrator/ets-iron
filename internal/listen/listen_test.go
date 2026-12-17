package listen

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestParse(t *testing.T) {
	tests := []struct {
		in, network, address string
		wantErr              bool
	}{
		{in: "unix:///run/x.sock", network: "unix", address: "/run/x.sock"},
		{in: "unix:rel/x.sock", network: "unix", address: "rel/x.sock"},
		{in: "/tmp/x.sock", network: "unix", address: "/tmp/x.sock"},
		{in: "tcp://127.0.0.1:9000", network: "tcp", address: "127.0.0.1:9000"},
		{in: "127.0.0.1:9000", network: "tcp", address: "127.0.0.1:9000"},
		{in: "[::1]:9000", network: "tcp", address: "[::1]:9000"},
		{in: "", wantErr: true},
		{in: "unix://", wantErr: true},
		{in: "localhost", wantErr: true},
	}
	for _, tt := range tests {
		network, address, err := Parse(tt.in)
		if (err != nil) != tt.wantErr || network != tt.network || address != tt.address {
			t.Errorf("Parse(%q) = %q, %q, %v", tt.in, network, address, err)
		}
	}
}

func TestIsLoopback(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:1": true, "[::1]:1": true, "localhost:1": true,
		"0.0.0.0:1": false, ":1": false, "192.168.1.2:1": false, "example.com:1": false,
	} {
		if got := IsLoopback(addr); got != want {
			t.Errorf("IsLoopback(%q) = %v, want %v", addr, got, want)
		}
	}
}

func TestUnix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix sockets and file modes")
	}
	path := filepath.Join(t.TempDir(), "sub", "t.sock")

	lis, err := Unix(path, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("socket mode = %o, want 600", fi.Mode().Perm())
	}
	if di, _ := os.Stat(filepath.Dir(path)); di.Mode().Perm() != 0o700 {
		t.Errorf("dir mode = %o, want 700", di.Mode().Perm())
	}

	// A live socket is not taken over.
	if _, err := Unix(path, 0o600); err == nil {
		t.Fatal("expected an error while another listener is active")
	}

	// A stale one is replaced.
	lis.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = lis.Close()
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("expected the stale socket to remain: %v", err)
	}
	lis2, err := Unix(path, 0o660)
	if err != nil {
		t.Fatalf("stale socket was not replaced: %v", err)
	}
	defer lis2.Close()
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o660 {
		t.Errorf("socket mode = %o, want 660", fi.Mode().Perm())
	}

	// A regular file in the way is left alone.
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Unix(file, 0o600); err == nil {
		t.Fatal("expected an error for a non-socket path")
	}
}
