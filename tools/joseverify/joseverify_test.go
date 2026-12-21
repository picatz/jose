package joseverify_test

import (
	"path/filepath"
	"testing"

	"github.com/picatz/jose/tools/joseverify"
	"golang.org/x/tools/go/analysis/analysistest"
)

func TestVerify(t *testing.T) {
	dir, err := filepath.Abs("../testdata")
	if err != nil {
		t.Fatal(err)
	}
	a := joseverify.Analyzer
	analysistest.Run(t, dir, a, "verification")
	if err := a.Flags.Set("parsedclaims", "true"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Flags.Set("parsedclaims", "false") })
	analysistest.Run(t, dir, a, "readclaims")
}

func TestAlgorithmPolicy(t *testing.T) {
	dir := analysistest.TestData()
	a := joseverify.Analyzer
	analysistest.Run(t, dir, a, "verification")
	if err := a.Flags.Set("keyalg", "true"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Flags.Set("keyalg", "false") })
	analysistest.Run(t, dir, a, "keyalg")
}
