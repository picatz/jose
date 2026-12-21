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
	for _, tc := range []struct{ flag, pkg string }{
		{"parsedclaims", "readclaims"},
		{"keyalg", "keyalg"},
	} {
		t.Run(tc.flag, func(t *testing.T) {
			if err := a.Flags.Set(tc.flag, "true"); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { a.Flags.Set(tc.flag, "false") })
			analysistest.Run(t, dir, a, tc.pkg)
		})
	}
}
