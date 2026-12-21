package joseverify

import (
	"go/ast"
	"go/constant"
	"go/types"

	"golang.org/x/tools/go/analysis"
)

var keyAlgorithms bool

func init() {
	Analyzer.Flags.BoolVar(&keyAlgorithms, "keyalg", false, "require per-key algorithm pins in multi-algorithm jwt.Verifier literals")
}

// Check only explicit, constant allowlists. The default is mutable and
// a dynamic entry could authorize a key that appears to be excluded.
func checkAlgorithms(pass *analysis.Pass, fields map[string]ast.Expr) {
	list, ok := ast.Unparen(fields["Algorithms"]).(*ast.CompositeLit)
	if !ok {
		return
	}
	keys, ok := ast.Unparen(fields["Keys"]).(*ast.CompositeLit)
	if !ok {
		return
	}
	named, ok := types.Unalias(pass.TypesInfo.TypeOf(keys)).(*types.Named)
	if !ok || named.Obj().Name() != "Keys" || named.Obj().Pkg() == nil || named.Obj().Pkg().Path() != jwtPath {
		return
	}

	allowed := make(map[string]bool, len(list.Elts))
	for _, elem := range list.Elts {
		alg, ok := constantString(pass.TypesInfo, elementValue(elem))
		if !ok {
			return
		}
		if alg != "" {
			allowed[alg] = true
		}
	}
	for _, elem := range keys.Elts {
		key, ok := elementValue(elem).(*ast.CompositeLit)
		if !ok {
			continue
		}
		checkPin(pass, key, allowed)
	}
}

func elementValue(e ast.Expr) ast.Expr {
	if kv, ok := e.(*ast.KeyValueExpr); ok {
		e = kv.Value
	}
	return ast.Unparen(e)
}

func constantString(info *types.Info, e ast.Expr) (string, bool) {
	v := info.Types[e].Value
	if v == nil || v.Kind() != constant.String {
		return "", false
	}
	return constant.StringVal(v), true
}

func checkPin(pass *analysis.Pass, key *ast.CompositeLit, allowed map[string]bool) {
	for _, elem := range key.Elts {
		kv, ok := elem.(*ast.KeyValueExpr)
		if !ok {
			return // Skip positional keys.
		}
		field, ok := kv.Key.(*ast.Ident)
		if !ok || field.Name != "Algorithm" {
			continue
		}
		alg, ok := constantString(pass.TypesInfo, kv.Value)
		if !ok {
			return
		}
		if alg != "" {
			if !allowed[alg] {
				pass.ReportRangef(kv.Value, "key algorithm %q is excluded by jwt.Verifier.Algorithms", alg)
			}
			return
		}
	}
	if keyAlgorithms && len(allowed) > 1 {
		pass.ReportRangef(key, "set jwt.Key.Algorithm when allowing multiple algorithms")
	}
}
