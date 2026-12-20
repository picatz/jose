// Command josevet runs optional JOSE analyzers directly or via go vet -vettool.
package main

import (
	"github.com/picatz/jose/tools/joseassert"
	"github.com/picatz/jose/tools/josekeys"
	"github.com/picatz/jose/tools/joseverify"
	"golang.org/x/tools/go/analysis/multichecker"
)

func main() { multichecker.Main(joseassert.Analyzer, josekeys.Analyzer, joseverify.Analyzer) }
