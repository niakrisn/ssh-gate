package config

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Keep the original nodes until validation finishes. Missing fields are
// distinct from null or zero and use their owner's location in diagnostics.
type decoder struct {
	doc *Document
	err error
}

type raw struct {
	*decoder
	node, at *yaml.Node
	path     string
}

func (r raw) fail(format string, args ...any) {
	if r.err == nil {
		r.err = r.doc.errorf(r.at, "%s: %s", r.path, fmt.Sprintf(format, args...))
	}
}

func (r raw) present() bool {
	return r.node != nil
}

// entries visits keys in source order, including across merged documents.
func (r raw) entries(yield func(string, raw) bool) {
	if !r.present() || r.err != nil {
		return
	}
	if r.node.Kind != yaml.MappingNode {
		r.fail("expected a mapping")
		return
	}
	for i := 0; i < len(r.node.Content); i += 2 {
		k, n := r.node.Content[i], r.node.Content[i+1]
		if !yield(k.Value, raw{r.decoder, n, k, r.path + "." + k.Value}) || r.err != nil {
			return
		}
	}
}

func (r raw) only(fields ...string) raw {
	for name, child := range r.entries {
		if !slices.Contains(fields, name) {
			child.fail("unknown or unsupported field")
		}
	}
	return r
}

func (r raw) get(name string) raw {
	for key, child := range r.entries {
		if name == key {
			return child
		}
	}
	return raw{r.decoder, nil, r.at, r.path + "." + name}
}

func (r raw) list() []raw {
	if !r.present() || r.err != nil {
		return nil
	}
	if r.node.Kind != yaml.SequenceNode {
		r.fail("expected a list")
		return nil
	}
	items := make([]raw, 0, len(r.node.Content))
	for i, n := range r.node.Content {
		items = append(items, raw{r.decoder, n, n, fmt.Sprintf("%s[%d]", r.path, i)})
	}
	return items
}

func (r raw) text() string {
	if !r.present() || r.node.Tag != "!!str" || r.node.Value == "" ||
		strings.TrimSpace(r.node.Value) != r.node.Value || strings.ContainsAny(r.node.Value, "\x00\r\n") {
		r.fail("expected a non-empty string")
		return ""
	}
	return r.node.Value
}

func (r raw) textOr(fallback string) string {
	if !r.present() {
		return fallback
	}
	return r.text()
}

func (r raw) boolOr(fallback bool) bool {
	if !r.present() {
		return fallback
	}
	var b bool
	if r.node.Tag != "!!bool" || r.node.Decode(&b) != nil {
		r.fail("expected a boolean")
	}
	return b
}

func (r raw) numberOr(fallback, min, max uint64) uint64 {
	if !r.present() {
		return fallback
	}
	// YAML v3 may read a leading zero as octal. Only plain decimal is valid.
	if len(r.node.Value) > 1 && r.node.Value[0] == '0' {
		r.fail("expected a decimal integer without leading zeros")
		return fallback
	}
	n, err := strconv.ParseUint(r.node.Value, 10, 64)
	if r.node.Tag != "!!int" || err != nil || n < min || n > max {
		r.fail("expected an integer in %d..%d", min, max)
		return fallback
	}
	return n
}

func (r raw) durationOr(fallback time.Duration) time.Duration {
	if !r.present() {
		return fallback
	}
	d, err := time.ParseDuration(r.text())
	if err != nil || d <= 0 {
		r.fail("expected a positive duration")
	}
	return d
}
