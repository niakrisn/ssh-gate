package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestIncludeTree(t *testing.T) {
	dir := t.TempDir()
	write := func(name, data string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	main := write("main.yaml", `include:
  - d/*.yaml
  - last.yaml
access:
  rules: [{action: parent}]
routing:
  default: direct
ingresses:
  parent: {type: http}
`)
	write("last.yaml", "routing: {rules: [{upstream: last}]}\n")
	write("d/02.yaml", "access: {rules: [{action: '02'}]}\nrouting: {rules: [{upstream: second}]}\n")
	write("d/01.yaml", "include: [sub/leaf.yaml]\nrouting: {rules: [{upstream: first}]}\n")
	leaf := write("d/sub/leaf.yaml", `access:
  rules:
    - action: "01"
  default: deny
routing:
  rules: [{upstream: leaf}]
ingresses:
  child: {type: socks5}
`)
	doc, err := Read(main)
	if err != nil {
		t.Fatal(err)
	}
	lookup := func(n *yaml.Node, name string) *yaml.Node {
		t.Helper()
		for i := 0; i < len(n.Content); i += 2 {
			if n.Content[i].Value == name {
				return n.Content[i+1]
			}
		}
		t.Fatalf("missing field %q", name)
		return nil
	}
	if doc.Root.Kind != yaml.MappingNode || len(doc.Root.Content) != 6 {
		t.Fatalf("expected only access, routing and ingresses, got %+v", doc.Root)
	}
	checkOrder := func(section *yaml.Node, field, want string) {
		t.Helper()
		var values []string
		for _, rule := range lookup(section, "rules").Content {
			values = append(values, lookup(rule, field).Value)
		}
		if got := strings.Join(values, ","); got != want {
			t.Errorf("%s order = %q, want %q", field, got, want)
		}
	}
	for _, tt := range []struct{ section, field, order, fallback string }{
		{"access", "action", "01,02,parent", "deny"},
		{"routing", "upstream", "leaf,first,second,last", "direct"},
	} {
		section := lookup(doc.Root, tt.section)
		checkOrder(section, tt.field, tt.order)
		if got := lookup(section, "default").Value; got != tt.fallback {
			t.Errorf("%s default = %q, want %q", tt.section, got, tt.fallback)
		}
	}
	ingresses := lookup(doc.Root, "ingresses")
	rules := lookup(lookup(doc.Root, "access"), "rules")
	for _, tt := range []struct {
		node *yaml.Node
		file string
		line int
	}{
		{doc.Root, main, 1},
		{rules.Content[0], leaf, 3},
		{rules.Content[0].Content[0], leaf, 3},
		{rules.Content[1], filepath.Join(dir, "d/02.yaml"), 1},
		{rules.Content[2], main, 5},
		{lookup(lookup(ingresses, "child"), "type"), leaf, 8},
		{lookup(ingresses, "parent"), main, 9},
	} {
		if file, line := doc.Origin(tt.node); file != tt.file || line != tt.line {
			t.Errorf("origin = %s:%d, want %s:%d", file, line, tt.file, tt.line)
		}
	}

	// In full paths the '-' in d-ext sorts before the '/' in d/01.yaml.
	write("d-ext/01.yaml", "access: {rules: [{action: deny}]}\nrouting: {rules: [{upstream: edge}]}\n")
	glob, err := Read(write("glob.yaml", "include: 'd*/*.yaml'\n"))
	if err != nil {
		t.Fatal(err)
	}
	checkOrder(lookup(glob.Root, "access"), "action", "deny,01,02")
	checkOrder(lookup(glob.Root, "routing"), "upstream", "edge,leaf,first,second")

	if err := os.Symlink(main, filepath.Join(dir, "d/back.link")); err != nil {
		t.Fatal(err)
	}
	write("d/02.yaml", "include:\n  - back.link\n")
	checkIncludeError(t, main, "cycle", "main.yaml:2", "d/02.yaml:2")
}

func TestIncludeTreeConflicts(t *testing.T) {
	for _, tt := range []struct{ name, child, parent string }{
		{"ingress", "ingresses:\n  public: {type: socks5}", "ingresses:\n  public: {type: http}"},
		{"provider", "authentication:\n  corp: {}", "authentication:\n  corp: {}"},
		{"upstream", "upstreams:\n  edge: {}", "upstreams:\n  edge: {}"},
		{"resolver", "resolvers:\n  local: {}", "resolvers:\n  local: {}"},
		{"access", "access:\n  default: deny", "access:\n  default: allow"},
		{"routing", "routing:\n  default: edge", "routing:\n  default: direct"},
		{"singleton", "\nlogging: {access: false}", "\nlogging: {access: false}"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			main := filepath.Join(dir, "main.yaml")
			if err := os.WriteFile(main, []byte("include: [child.yaml]\n"+tt.parent), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "child.yaml"), []byte(tt.child), 0600); err != nil {
				t.Fatal(err)
			}
			checkIncludeError(t, main, "main.yaml:3", "child.yaml:2")
		})
	}
}

func TestIncludeTreeLiteralDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "config[local]")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	main := filepath.Join(dir, "main.yaml")
	if err := os.WriteFile(main, []byte("include: '*.conf'"), 0600); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(dir, "child.conf")
	if err := os.WriteFile(child, []byte("storage: {directory: /tmp}"), 0600); err != nil {
		t.Fatal(err)
	}
	doc, err := Read(main)
	if err != nil {
		t.Fatal(err)
	}
	if file, _ := doc.Origin(doc.Root.Content[0]); file != child {
		t.Errorf("included %q, want %q", file, child)
	}
}

func TestIncludeTreeInvalid(t *testing.T) {
	for _, tt := range []struct {
		name, data string
		want       []string
	}{
		{"empty glob", "include:\n  - sub/*.yaml", []string{"main.yaml:2", "sub/*.yaml"}},
		{"invalid glob", "include: ['[']", []string{"main.yaml:1"}},
		{"missing", "include: [absent.yaml]", []string{"main.yaml:1", "absent.yaml"}},
		{"repeat", "include:\n  - child.yaml\n  - alias.yaml", []string{"main.yaml:2", "main.yaml:3", "already"}},
		{"extra document", "{}\n---\n{}", []string{"main.yaml:2"}},
		{"empty", "", []string{"main.yaml:1"}},
		{"syntax", "access:\n  default: @bad", []string{"main.yaml:2"}},
		{"trailing syntax", "{}\n---\n@bad", []string{"main.yaml:3"}},
		{"alias", "access: &a {rules: []}\nrouting: *a", []string{"main.yaml:2"}},
		{"tagged mapping", "access: !other {}", []string{"main.yaml:1"}},
		{"tagged rules", "routing:\n  rules: !other []", []string{"main.yaml:2"}},
		{"non-map", "[]", []string{"main.yaml:1"}},
		{"invalid path", "include: [42]", []string{"main.yaml:1"}},
		{"blank path", "include: ['']", []string{"main.yaml:1"}},
		{"invalid map", "ingresses: []", []string{"main.yaml:1"}},
		{"invalid rules", "routing:\n  rules: {}", []string{"main.yaml:2"}},
		{"duplicate section", "access: {}\n'access': {}", []string{"main.yaml:1", "main.yaml:2"}},
		{"duplicate field", "access:\n  rules:\n    - action: allow\n      action: deny", []string{"main.yaml:3", "main.yaml:4"}},
		{"non-string key", "upstreams:\n  42: {}", []string{"main.yaml:2"}},
		{"empty key", "resolvers:\n  '': {}", []string{"main.yaml:2"}},
		{"complex key", "routing:\n  ? [a, b]\n  : x", []string{"main.yaml:2"}},
		{"merge", "ingresses:\n  a: &base {type: http}\n  b:\n    <<: *base\n    type: socks5", []string{"main.yaml:4"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			main := filepath.Join(dir, "main.yaml")
			if err := os.WriteFile(main, []byte(tt.data), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "child.yaml"), []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("child.yaml", filepath.Join(dir, "alias.yaml")); err != nil {
				t.Fatal(err)
			}
			checkIncludeError(t, main, tt.want...)
		})
	}
}

func checkIncludeError(t *testing.T, path string, want ...string) {
	t.Helper()
	doc, err := Read(path)
	if doc != nil || err == nil {
		t.Fatalf("expected an error, got %v, %v", doc, err)
	}
	for _, part := range want {
		if !strings.Contains(err.Error(), part) {
			t.Errorf("error %q does not contain %q", err, part)
		}
	}
}
