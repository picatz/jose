package jose_test

import (
	"os"
	"strings"
	"testing"
)

// The Go example checks the output. Keep the copyable program identical
// apart from its entry point and the example's output directive.
func TestREADMEQuickstart(t *testing.T) {
	readme, err := os.ReadFile("../README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(readme), "## Quickstart\n")
	if !ok {
		t.Fatal("README is missing the Quickstart")
	}
	section, _, _ = strings.Cut(section, "\n## ")
	_, block, ok := strings.Cut(section, "```go\n")
	program, _, closed := strings.Cut(block, "\n```")
	if !ok || !closed {
		t.Fatal("Quickstart needs a complete Go code block")
	}

	example, err := os.ReadFile("readme_test.go")
	if err != nil {
		t.Fatal(err)
	}
	want := strings.NewReplacer(
		"package jose_test", "package main",
		"func Example_quickstart()", "func main()",
		"\t// Output: alice\n", "",
	).Replace(string(example))
	if program+"\n" != want {
		t.Errorf("README Quickstart differs from Example_quickstart. Expected:\n%s", want)
	}
}
