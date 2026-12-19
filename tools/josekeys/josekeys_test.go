package josekeys_test

import (
	"path/filepath"
	"testing"

	"github.com/picatz/jose/tools/josekeys"
	"golang.org/x/tools/go/analysis/analysistest"
)

func TestKeys(t *testing.T) {
	testdata, err := filepath.Abs("../testdata")
	if err != nil {
		t.Fatal(err)
	}
	analysistest.RunWithSuggestedFixes(t, testdata, josekeys.Analyzer, "example")
}
