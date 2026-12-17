package service

import (
	"encoding/xml"
	"io"
	"strings"
	"testing"
)

func TestRenderSystemd(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "")
	def, err := Render("linux", "/home/me", []string{
		"/home/me/.local/share/gh/extensions/gh-ets-iron/gh-ets-iron", "serve",
		"--gh-path", "/opt/my tools/gh", "--placeholder", "a%b$c",
	})
	if err != nil {
		t.Fatal(err)
	}
	if def.Path != "/home/me/.config/systemd/user/gh-ets-iron.service" {
		t.Errorf("path = %s", def.Path)
	}
	want := `ExecStart=/home/me/.local/share/gh/extensions/gh-ets-iron/gh-ets-iron serve --gh-path "/opt/my tools/gh" --placeholder a%%b$$c` + "\n"
	if !strings.Contains(def.Content, want) {
		t.Errorf("unit does not contain %q:\n%s", want, def.Content)
	}
	for _, s := range []string{"Restart=on-failure", "WantedBy=default.target"} {
		if !strings.Contains(def.Content, s) {
			t.Errorf("unit is missing %q", s)
		}
	}
}

func TestRenderLaunchd(t *testing.T) {
	def, err := Render("darwin", "/Users/me", []string{"/Users/me/bin/gh-ets-iron", "serve", "--placeholder", "a<&>b"})
	if err != nil {
		t.Fatal(err)
	}
	if def.Path != "/Users/me/Library/LaunchAgents/io.github.disintegrator.gh-ets-iron.plist" {
		t.Errorf("path = %s", def.Path)
	}

	// Must be well-formed XML with the arguments intact.
	var strs []string
	dec := xml.NewDecoder(strings.NewReader(def.Content))
	dec.Strict = false
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("plist is not well-formed: %v", err)
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "string" {
			var s string
			if err := dec.DecodeElement(&s, &se); err != nil {
				t.Fatal(err)
			}
			strs = append(strs, s)
		}
	}
	got := strings.Join(strs, "|")
	want := LaunchdLabel + "|/Users/me/bin/gh-ets-iron|serve|--placeholder|a<&>b|Background|/Users/me/Library/Logs/gh-ets-iron.log|/Users/me/Library/Logs/gh-ets-iron.log"
	if got != want {
		t.Errorf("strings = %s\nwant      %s", got, want)
	}
	if !strings.Contains(def.Content, "<key>KeepAlive</key>\n\t<true/>") {
		t.Error("plist is missing KeepAlive")
	}
}

func TestRenderErrors(t *testing.T) {
	if _, err := Render("windows", `C:\Users\me`, []string{"/x"}); err == nil {
		t.Error("expected an error for an unsupported OS")
	}
	if _, err := Render("linux", "/home/me", []string{"gh-ets-iron"}); err == nil {
		t.Error("expected an error for a relative executable")
	}
	if _, err := Render("linux", "/home/me", nil); err == nil {
		t.Error("expected an error for an empty command")
	}
}
