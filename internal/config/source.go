// Package config reads and validates ssh-gate configuration.
package config

import (
	"fmt"
	"io"
	"os"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Document contains one merged YAML mapping. Node pointers retain their
// original source locations across includes.
type Document struct {
	Root  *yaml.Node
	files map[*yaml.Node]string
}

// Origin returns the file and line of a node in the document.
func (d *Document) Origin(node *yaml.Node) (file string, line int) {
	if file, ok := d.files[node]; ok {
		return file, node.Line
	}
	return "", 0
}

func (d *Document) errorf(node *yaml.Node, format string, args ...any) error {
	file, line := d.Origin(node)
	return fmt.Errorf("%s:%d: %w", file, line, fmt.Errorf(format, args...))
}

func (d *Document) duplicate(first, next *yaml.Node) error {
	file, line := d.Origin(first)
	return d.errorf(next, "duplicate %q, first defined at %s:%d", next.Value, file, line)
}

func (d *Document) parse(path string) (*yaml.Node, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%s:1: %w", path, err)
	}
	defer f.Close()
	dec := yaml.NewDecoder(f)
	var doc, extra yaml.Node
	if err := dec.Decode(&doc); err == io.EOF {
		return nil, fmt.Errorf("%s:1: empty document", path)
	} else if err != nil {
		return nil, syntaxError(path, err)
	}
	if err := dec.Decode(&extra); err == nil {
		return nil, fmt.Errorf("%s:%d: unexpected second document", path, extra.Line)
	} else if err != io.EOF {
		return nil, syntaxError(path, err)
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s:%d: expected a mapping", path, root.Line)
	}
	if err := d.index(path, root); err != nil {
		return nil, err
	}
	return root, nil
}

func syntaxError(path string, err error) error {
	// yaml.v3 exposes parser locations only in the error message.
	line := 1
	fmt.Sscanf(err.Error(), "yaml: line %d:", &line)
	return fmt.Errorf("%s:%d: %w", path, line, err)
}

// Check every map before merging, including nested rule and server fields.
// Decoding into yaml.Node alone does not detect duplicate keys.
func (d *Document) index(path string, n *yaml.Node) error {
	d.files[n] = path
	if n.Kind == yaml.AliasNode {
		return d.errorf(n, "YAML aliases are not supported")
	}
	if (n.Kind == yaml.MappingNode && n.Tag != "!!map") || (n.Kind == yaml.SequenceNode && n.Tag != "!!seq") {
		return d.errorf(n, "unsupported YAML tag %q", n.Tag)
	}
	if n.Kind == yaml.MappingNode {
		keys := make(map[string]*yaml.Node)
		for i := 0; i < len(n.Content); i += 2 {
			key := n.Content[i]
			d.files[key] = path
			if key.Tag == "!!merge" {
				return d.errorf(key, "YAML merge keys are not supported")
			}
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || strings.TrimSpace(key.Value) == "" {
				return d.errorf(key, "expected a non-empty string key")
			}
			if prev := keys[key.Value]; prev != nil {
				return d.duplicate(prev, key)
			}
			keys[key.Value] = key
			if err := d.index(path, n.Content[i+1]); err != nil {
				return err
			}
		}
		return nil
	}
	for _, child := range n.Content {
		if err := d.index(path, child); err != nil {
			return err
		}
	}
	return nil
}
