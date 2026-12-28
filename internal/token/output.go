package token

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"time"
)

// Fetched is a token and, when its source says so, when it expires.
type Fetched struct {
	Token string
	// Expiry is zero when it is not known.
	Expiry time.Time
}

// JSONFields says where the token is in JSON output: paths of object keys
// joined with dots, such as "credential.access_token".
type JSONFields struct {
	Token  string
	Expiry string // optional
}

// parseOutput reads the token from what a source produced. The output itself
// never appears in an error.
func parseOutput(out string, overflow bool, fields *JSONFields) (Fetched, error) {
	out = strings.TrimSpace(out)
	if fields == nil {
		if err := checkToken(out, overflow); err != nil {
			return Fetched{}, err
		}
		return Fetched{Token: out}, nil
	}
	if overflow {
		return Fetched{}, fmt.Errorf("more than %d bytes of output", maxOutput)
	}
	dec := json.NewDecoder(strings.NewReader(out))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return Fetched{}, errors.New("the output is not JSON")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Fetched{}, errors.New("the output is more than one JSON value")
	}

	tok, ok := lookup(doc, fields.Token).(string)
	if !ok {
		return Fetched{}, fmt.Errorf("the JSON output has no string at %q", fields.Token)
	}
	if err := checkToken(tok, false); err != nil {
		return Fetched{}, fmt.Errorf("%q in the JSON output: %w", fields.Token, err)
	}
	f := Fetched{Token: tok}
	if fields.Expiry != "" {
		var err error
		if f.Expiry, err = parseExpiry(lookup(doc, fields.Expiry)); err != nil {
			return Fetched{}, fmt.Errorf("%q in the JSON output: %w", fields.Expiry, err)
		}
	}
	return f, nil
}

func lookup(doc any, path string) any {
	for _, key := range strings.Split(path, ".") {
		m, ok := doc.(map[string]any)
		if !ok {
			return nil
		}
		doc = m[key]
	}
	return doc
}

// parseExpiry reads an RFC 3339 time or a Unix time in seconds. A time
// without a zone is refused: guessing it could keep a dead token for hours.
func parseExpiry(v any) (time.Time, error) {
	var s string
	switch x := v.(type) {
	case string:
		s = strings.TrimSpace(x)
	case json.Number:
		s = x.String()
	default:
		return time.Time{}, errors.New("no expiry there; expected an RFC 3339 time or a Unix time in seconds")
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	// A small number would be a lifetime rather than a point in time, and a
	// huge one milliseconds.
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 1e9 && n < 1e11 {
		return time.Unix(n, 0), nil
	}
	return time.Time{}, errors.New("not an RFC 3339 time with a zone, or a Unix time in seconds")
}

// File reads the token from a file, again at every fetch.
type File struct {
	Path string
	JSON *JSONFields
}

// Fetch implements Fetcher.
func (f File) Fetch(context.Context) (Fetched, error) {
	// Checked before opening: opening a named pipe would block.
	fi, err := os.Stat(f.Path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return Fetched{}, fmt.Errorf("%s does not exist", f.Path)
	case err != nil:
		return Fetched{}, err
	case !fi.Mode().IsRegular():
		return Fetched{}, fmt.Errorf("%s is not a regular file", f.Path)
	}
	file, err := os.Open(f.Path)
	if err != nil {
		return Fetched{}, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxOutput+1))
	if err != nil {
		return Fetched{}, err
	}
	out, err := parseOutput(string(data), len(data) > maxOutput, f.JSON)
	if err != nil {
		return Fetched{}, fmt.Errorf("%s: %w", f.Path, err)
	}
	return out, nil
}

// Env reads the token from an environment variable of this process.
type Env struct {
	Name string
}

// Fetch implements Fetcher.
func (e Env) Fetch(context.Context) (Fetched, error) {
	v := os.Getenv(e.Name)
	if v == "" {
		return Fetched{}, fmt.Errorf("the environment variable %s is not set in the service's environment", e.Name)
	}
	out, err := parseOutput(v, false, nil)
	if err != nil {
		return Fetched{}, fmt.Errorf("the environment variable %s: %w", e.Name, err)
	}
	return out, nil
}
