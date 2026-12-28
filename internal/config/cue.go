package config

import (
	_ "embed"
	"errors"
	"fmt"
	"slices"
	"strings"

	"cuelang.org/go/cue"
	"cuelang.org/go/cue/cuecontext"
	cueerrors "cuelang.org/go/cue/errors"

	"github.com/disintegrator/ets-iron/internal/app"
)

//go:embed schema.cue
var schemaSource string

// Schema returns the schema of the config file, as CUE with comments that
// explain it.
func Schema() string { return schemaSource }

// evaluate compiles a config document and checks its shape. The document is
// a single file: CUE's own packages can be imported, others cannot, so all
// of the policy is in the file. Evaluating CUE runs nothing and reads nothing.
func evaluate(data []byte, path string) (cue.Value, error) {
	ctx := cuecontext.New()
	schema := ctx.CompileString(schemaSource, cue.Filename("schema.cue"))
	doc := ctx.CompileBytes(data, cue.Filename(path))
	if err := doc.Err(); err != nil {
		return doc, shapeError(err, path)
	}
	v := schema.LookupPath(cue.ParsePath("#Config")).Unify(doc)
	if err := v.Validate(cue.Concrete(true), cue.Final()); err != nil {
		return v, shapeError(err, path)
	}
	return v, nil
}

// shapeError turns CUE's errors into one line each, with the position in the
// config file rather than in the schema.
func shapeError(err error, path string) error {
	var errs []error
	seen := map[string]bool{}
	for _, e := range cueerrors.Errors(err) {
		format, args := e.Msg()
		msg := fmt.Sprintf(format, args...)
		field := e.Path()
		if len(field) > 0 && field[0] == "#Config" {
			field = field[1:]
		}
		if len(field) > 0 {
			msg = strings.Join(field, ".") + ": " + msg
		}
		for _, pos := range cueerrors.Positions(e) {
			if pos.Filename() == path {
				msg = fmt.Sprintf("line %d: %s", pos.Line(), msg)
				break
			}
		}
		if !seen[msg] {
			seen[msg] = true
			errs = append(errs, errors.New(msg))
		}
	}
	errs = append(errs, errors.New("(`"+app.Name+" config schema` prints the fields and what they mean)"))
	return invalid(path, errs)
}

func invalid(path string, errs []error) error {
	return fmt.Errorf("%s is not valid:\n  %w", path, joinIndented(errs))
}

type entry struct {
	name  string
	value cue.Value
}

// entries lists the members of a field, or of v itself without one, in the order they are written.
func entries(v cue.Value, field string) []entry {
	if field != "" {
		if v = v.LookupPath(cue.ParsePath(field)); !v.Exists() {
			return nil
		}
	}
	var out []entry
	it, err := v.Fields()
	if err != nil {
		return nil
	}
	for it.Next() {
		out = append(out, entry{it.Selector().Unquoted(), it.Value()})
	}
	slices.SortStableFunc(out, func(a, b entry) int { return a.value.Pos().Compare(b.value.Pos()) })
	return out
}
