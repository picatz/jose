package joseassert_test

import (
	"path/filepath"
	"testing"

	"github.com/picatz/jose/tools/joseassert"
	"golang.org/x/tools/go/analysis/analysistest"
)

func TestAssertions(t *testing.T) {
	testdata, err := filepath.Abs("../testdata")
	if err != nil {
		t.Fatal(err)
	}
	analysistest.Run(t, testdata, joseassert.Analyzer, "assertions")
}
