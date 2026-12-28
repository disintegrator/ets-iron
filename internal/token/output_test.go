package token

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseOutputJSON(t *testing.T) {
	fields := &JSONFields{Token: "credential.access_token", Expiry: "credential.token_expiry"}
	when := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	for name, doc := range map[string]string{
		"RFC 3339":       `{"credential":{"access_token":"tok-value","token_expiry":"2027-01-02T03:04:05Z"},"other":1}`,
		"Unix seconds":   `{"credential":{"access_token":"tok-value","token_expiry":1798859045}}`,
		"Unix in quotes": `{"credential":{"access_token":"tok-value","token_expiry":"1798859045"}}`,
	} {
		if got, err := parseOutput(doc+"\n", false, fields); err != nil || got.Token != "tok-value" || !got.Expiry.Equal(when) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	for name, tt := range map[string]struct{ doc, want string }{
		"not JSON":        {`tok-value`, "not JSON"},
		"two values":      {`{} {"credential":"tok-value"}`, "more than one"},
		"no token":        {`{"credential":{"token":"tok-value"}}`, `no string at "credential.access_token"`},
		"not an object":   {`{"credential":"tok-value"}`, "no string at"},
		"a spaced token":  {`{"credential":{"access_token":"tok-value x"}}`, "spaces"},
		"no expiry":       {`{"credential":{"access_token":"tok-value"}}`, "no expiry there"},
		"no zone":         {`{"credential":{"access_token":"tok-value","token_expiry":"2027-01-02 03:04:05"}}`, "not an RFC 3339"},
		"a lifetime":      {`{"credential":{"access_token":"tok-value","token_expiry":3600}}`, "not an RFC 3339"},
		"in milliseconds": {`{"credential":{"access_token":"tok-value","token_expiry":1798859045000}}`, "not an RFC 3339"},
	} {
		_, err := parseOutput(tt.doc, false, fields)
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v, want %q", name, err, tt.want)
		} else if strings.Contains(err.Error(), "tok-value") {
			t.Errorf("%s: the error shows the token: %v", name, err)
		}
	}
}

func TestFile(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "token")
	if _, err := (File{Path: path}).Fetch(ctx); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("missing file: %v", err)
	}
	write := func(s string) {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("one\n")
	if got, err := (File{Path: path}).Fetch(ctx); err != nil || got.Token != "one" {
		t.Errorf("%+v, %v", got, err)
	}
	write(`{"token":"two"}`)
	if got, err := (File{Path: path, JSON: &JSONFields{Token: "token"}}).Fetch(ctx); err != nil || got.Token != "two" {
		t.Errorf("JSON: %+v, %v", got, err)
	}
	write("secret line\nanother")
	if _, err := (File{Path: path}).Fetch(ctx); err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("two lines: %v", err)
	}
	if _, err := (File{Path: filepath.Dir(path)}).Fetch(ctx); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("directory: %v", err)
	}
}

func TestEnv(t *testing.T) {
	t.Setenv("ETS_TEST_KEY", "sk-one")
	if got, err := (Env{Name: "ETS_TEST_KEY"}).Fetch(context.Background()); err != nil || got.Token != "sk-one" {
		t.Errorf("%+v, %v", got, err)
	}
	t.Setenv("ETS_TEST_KEY", "")
	if _, err := (Env{Name: "ETS_TEST_KEY"}).Fetch(context.Background()); err == nil || !strings.Contains(err.Error(), "ETS_TEST_KEY is not set") {
		t.Errorf("unset: %v", err)
	}
}
