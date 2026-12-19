package service

import (
	"encoding/xml"
	"io"
	"strings"
	"testing"
)

func TestRenderSystemd(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "")
	def, err := Render("linux", "/home/me", Spec{
		Command: []string{"/home/me/.local/bin/ets-iron", "serve", "--config", "/home/me/my configs/a%b$c.toml"},
		Path:    `/home/me/.local/share/mise/shims:/opt/odd "dir"/bin:/usr/bin:/home/me/100%`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if def.Path != "/home/me/.config/systemd/user/ets-iron.service" {
		t.Errorf("path = %s", def.Path)
	}
	for _, want := range []string{
		`ExecStart=/home/me/.local/bin/ets-iron serve --config "/home/me/my configs/a%%b$$c.toml"` + "\n",
		// Environment= expands specifiers but not variables.
		`Environment="PATH=/home/me/.local/share/mise/shims:/opt/odd \"dir\"/bin:/usr/bin:/home/me/100%%"` + "\n",
		"Restart=on-failure",
		"WantedBy=default.target",
		"Documentation=https://github.com/disintegrator/ets-iron",
	} {
		if !strings.Contains(def.Content, want) {
			t.Errorf("unit does not contain %q:\n%s", want, def.Content)
		}
	}
}

func TestRenderSystemdWithoutPath(t *testing.T) {
	def, err := Render("linux", "/home/me", Spec{Command: []string{"/bin/ets-iron", "serve"}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(def.Content, "Environment=") {
		t.Errorf("unexpected Environment= line:\n%s", def.Content)
	}
}

func TestRenderSystemdHonoursXDGConfigHome(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "/xdg")
	def, err := Render("linux", "/home/me", Spec{Command: []string{"/bin/ets-iron"}})
	if err != nil {
		t.Fatal(err)
	}
	if def.Path != "/xdg/systemd/user/ets-iron.service" {
		t.Errorf("path = %s", def.Path)
	}
}

func TestRenderLaunchd(t *testing.T) {
	def, err := Render("darwin", "/Users/me", Spec{
		Command: []string{"/Users/me/bin/ets-iron", "serve", "--config", "/Users/me/a<&>b.toml"},
		Path:    "/opt/homebrew/bin:/Users/me/<odd>&dir:/usr/bin",
	})
	if err != nil {
		t.Fatal(err)
	}
	if def.Path != "/Users/me/Library/LaunchAgents/io.github.disintegrator.ets-iron.plist" {
		t.Errorf("path = %s", def.Path)
	}

	// Must be well-formed XML with the arguments intact.
	var strs, keys []string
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
		if se, ok := tok.(xml.StartElement); ok && (se.Name.Local == "string" || se.Name.Local == "key") {
			var s string
			if err := dec.DecodeElement(&s, &se); err != nil {
				t.Fatal(err)
			}
			if se.Name.Local == "key" {
				keys = append(keys, s)
			} else {
				strs = append(strs, s)
			}
		}
	}
	got := strings.Join(strs, "|")
	want := LaunchdLabel + "|/Users/me/bin/ets-iron|serve|--config|/Users/me/a<&>b.toml|/opt/homebrew/bin:/Users/me/<odd>&dir:/usr/bin|Background|/Users/me/Library/Logs/ets-iron.log|/Users/me/Library/Logs/ets-iron.log"
	if got != want {
		t.Errorf("strings = %s\nwant      %s", got, want)
	}
	if k := strings.Join(keys, ","); k != "Label,ProgramArguments,EnvironmentVariables,PATH,RunAtLoad,KeepAlive,ThrottleInterval,ProcessType,StandardOutPath,StandardErrorPath" {
		t.Errorf("keys = %s", k)
	}
	if !strings.Contains(def.Content, "<key>KeepAlive</key>\n\t<true/>") {
		t.Error("plist is missing KeepAlive")
	}
}

func TestRenderErrors(t *testing.T) {
	if _, err := Render("windows", `C:\Users\me`, Spec{Command: []string{"/x"}}); err == nil {
		t.Error("expected an error for an unsupported OS")
	}
	if _, err := Render("linux", "/home/me", Spec{Command: []string{"ets-iron"}}); err == nil {
		t.Error("expected an error for a relative executable")
	}
	if _, err := Render("linux", "/home/me", Spec{}); err == nil {
		t.Error("expected an error for an empty command")
	}
}

func TestLogHint(t *testing.T) {
	if got := LogHint("darwin", "/Users/me"); got != "tail -f /Users/me/Library/Logs/ets-iron.log" {
		t.Errorf("darwin: %s", got)
	}
	if got := LogHint("linux", "/home/me"); got != "journalctl --user -u ets-iron.service -f" {
		t.Errorf("linux: %s", got)
	}
}
