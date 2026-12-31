package cloudformation

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/roei10101/pqscan/internal/textpos"
	"github.com/roei10101/pqscan/internal/yaml"
)

// level is an open object or array.
type level struct {
	object bool
	key    string // the current key of an object
	hasKey bool   // key was read, its value comes next
}

// parseJSON reads a JSON document into the form the YAML reader returns, so
// both notations are checked by the same code. A syntax error ends the
// document there.
func parseJSON(content []byte) yaml.Document {
	var (
		doc   yaml.Document
		stack []level
		idx   = textpos.New(content)
		dec   = json.NewDecoder(bytes.NewReader(content))
	)
	dec.UseNumber() // numbers keep their spelling
	for {
		start := dec.InputOffset()
		tok, err := dec.Token()
		if err != nil {
			return doc
		}
		if d, ok := tok.(json.Delim); ok {
			if d == '{' || d == '[' {
				stack = append(stack, level{object: d == '{'})
				continue
			}
			stack = stack[:len(stack)-1]
		} else if top := len(stack) - 1; top >= 0 && stack[top].object && !stack[top].hasKey {
			stack[top].key, _ = tok.(string)
			stack[top].hasKey = true
			continue
		} else if path := keys(stack); len(path) > 0 {
			skipped := bytes.TrimLeft(content[start:], " \t\r\n:,")
			last := len(path) - 1
			e := yaml.Entry{Parent: strings.Join(path[:last], "."), Key: path[last]}
			e.Line, e.Column = idx.Pos(len(content) - len(skipped))
			switch v := tok.(type) {
			case string:
				e.Value = v
			case json.Number:
				e.Value = v.String()
			}
			doc = append(doc, e)
		}
		// A value is complete, so its object expects a key again.
		if top := len(stack) - 1; top >= 0 {
			stack[top].hasKey = false
		}
	}
}

// keys returns the object keys that lead to the current value. As in the YAML
// reader, positions in arrays are left out.
func keys(stack []level) []string {
	var path []string
	for _, l := range stack {
		if l.object {
			path = append(path, l.key)
		}
	}
	return path
}
