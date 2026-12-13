package config

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

type setting struct{ section, name string }
type declaration struct{ key, value *yaml.Node }

type includeReader struct {
	*Document
	active   map[string]bool
	seen     map[string]*yaml.Node
	sections map[string]*yaml.Node
	declared map[setting]declaration
}

// Read expands each include in list order before the including file.
func Read(path string) (*Document, error) {
	r := includeReader{
		Document: &Document{files: make(map[*yaml.Node]string)},
		active:   make(map[string]bool),
		seen:     make(map[string]*yaml.Node),
		sections: make(map[string]*yaml.Node),
		declared: make(map[setting]declaration),
	}
	if err := r.visit(path, nil); err != nil {
		return nil, err
	}
	return r.Document, nil
}

func (r *includeReader) visit(path string, from *yaml.Node) error {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("%s:1: %w", path, err)
	}
	real, err = filepath.Abs(real)
	if err != nil {
		return fmt.Errorf("%s:1: %w", path, err)
	}
	if r.active[real] {
		return fmt.Errorf("include cycle through %s", path)
	}
	if prev, ok := r.seen[real]; ok {
		file, line := r.Origin(prev)
		return fmt.Errorf("%s already included at %s:%d", path, file, line)
	}
	r.seen[real] = from
	r.active[real] = true
	defer delete(r.active, real)

	root, err := r.parse(path)
	if err != nil {
		return err
	}
	if from == nil {
		r.Root = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Line: root.Line, Column: root.Column}
		r.files[r.Root] = path
	}
	for i := 0; i < len(root.Content); i += 2 {
		if root.Content[i].Value == "include" {
			if err := r.expand(path, root.Content[i+1]); err != nil {
				return err
			}
		}
	}
	return r.merge(root)
}

// Only the pattern from YAML may contain glob operators. The parent
// directory is a literal path, even if it came from an earlier glob.
var quoteIncludeDir = strings.NewReplacer(
	"\\", "\\\\", "*", "\\*", "?", "\\?", "[", "\\[",
)

func (r *includeReader) expand(path string, include *yaml.Node) error {
	patterns := include.Content
	if include.Kind != yaml.SequenceNode {
		patterns = []*yaml.Node{include}
	}
	for _, pattern := range patterns {
		if pattern.Kind != yaml.ScalarNode || pattern.Tag != "!!str" || strings.TrimSpace(pattern.Value) == "" {
			return r.errorf(pattern, "include expects a non-empty path")
		}
		glob := pattern.Value
		if !filepath.IsAbs(glob) {
			glob = filepath.Join(quoteIncludeDir.Replace(filepath.Dir(path)), glob)
		}
		paths, err := filepath.Glob(glob)
		if err != nil {
			return r.errorf(pattern, "include %q: %w", pattern.Value, err)
		}
		if len(paths) == 0 {
			return r.errorf(pattern, "include %q matched no files", pattern.Value)
		}
		// Glob sorts each directory separately, not the full paths.
		slices.Sort(paths)
		for _, match := range paths {
			if err := r.visit(match, pattern); err != nil {
				return r.errorf(pattern, "include %q: %w", pattern.Value, err)
			}
		}
	}
	return nil
}

func (r *includeReader) merge(root *yaml.Node) error {
	for i := 0; i < len(root.Content); i += 2 {
		key, value := root.Content[i], root.Content[i+1]
		switch key.Value {
		case "include":
			continue
		case "authentication", "resolvers", "upstreams", "ingresses", "access", "routing":
			if value.Kind != yaml.MappingNode {
				return r.errorf(value, "%s must be a mapping", key.Value)
			}
			entries := value.Content
			dst := r.sections[key.Value]
			if dst == nil {
				dst = value
				dst.Content = nil
				r.sections[key.Value] = dst
				r.Root.Content = append(r.Root.Content, key, dst)
			}
			for j := 0; j < len(entries); j += 2 {
				if err := r.add(dst, key.Value, entries[j], entries[j+1]); err != nil {
					return err
				}
			}
		default:
			if err := r.add(r.Root, "", key, value); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *includeReader) add(dst *yaml.Node, section string, key, value *yaml.Node) error {
	rules := (section == "access" || section == "routing") && key.Value == "rules"
	if rules && value.Kind != yaml.SequenceNode {
		return r.errorf(value, "%s.rules must be a sequence", section)
	}
	id := setting{section, key.Value}
	if prev, ok := r.declared[id]; ok {
		if !rules {
			return r.duplicate(prev.key, key)
		}
		prev.value.Content = append(prev.value.Content, value.Content...)
		return nil
	}
	r.declared[id] = declaration{key, value}
	dst.Content = append(dst.Content, key, value)
	return nil
}
