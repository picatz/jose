package joseassert

import (
	"go/ast"
	"go/types"

	"golang.org/x/tools/go/analysis"
)

// Analyzer checks assertions directly on indexed JOSE values.
var Analyzer = &analysis.Analyzer{
	Name: "joseassert",
	Doc:  "check for unchecked type assertions on JWT claims, JOSE headers and JWK members",
	Run:  run,
}

func run(pass *analysis.Pass) (any, error) {
	for _, file := range pass.Files {
		if ast.IsGenerated(file) {
			continue
		}
		for node := range ast.Preorder(file) {
			assertion, ok := node.(*ast.TypeAssertExpr)
			// Type switches and two-value assertions handle mismatches.
			if !ok || assertion.Type == nil {
				continue
			}
			if _, ok := pass.TypesInfo.TypeOf(assertion).(*types.Tuple); ok {
				continue
			}
			index, ok := ast.Unparen(assertion.X).(*ast.IndexExpr)
			if !ok {
				continue
			}
			named, ok := types.Unalias(pass.TypesInfo.TypeOf(index.X)).(*types.Named)
			if !ok || named.Obj().Pkg() == nil {
				continue
			}
			obj := named.Obj()
			switch obj.Pkg().Path() + "." + obj.Name() {
			case "github.com/picatz/jose/pkg/jwt.ClaimsSet", "github.com/picatz/jose/pkg/header.Parameters",
				"github.com/picatz/jose/pkg/jwk.Key":
				pass.ReportRangef(assertion, "single-value assertion on %s can panic on a missing or mistyped value; use a two-value assertion or type switch", obj.Name())
			}
		}
	}
	return nil, nil
}
