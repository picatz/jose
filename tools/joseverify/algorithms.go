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
func checkAlgorithms(pass *analysis.Pass, lit *ast.CompositeLit) {
	list, ok := fieldValue(lit, "Algorithms").(*ast.CompositeLit)
	if !ok {
		return
	}
	keys, ok := fieldValue(lit, "Keys").(*ast.CompositeLit)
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

func fieldValue(lit *ast.CompositeLit, name string) ast.Expr {
	for _, elem := range lit.Elts {
		kv, ok := elem.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if field, ok := kv.Key.(*ast.Ident); ok && field.Name == name {
			return ast.Unparen(kv.Value)
		}
	}
	return nil
}

func checkPin(pass *analysis.Pass, key *ast.CompositeLit, allowed map[string]bool) {
	if len(key.Elts) > 0 {
		if _, keyed := key.Elts[0].(*ast.KeyValueExpr); !keyed {
			return
		}
	}
	if pin := fieldValue(key, "Algorithm"); pin != nil {
		alg, ok := constantString(pass.TypesInfo, pin)
		if !ok {
			return
		}
		if alg != "" {
			if !allowed[alg] {
				pass.ReportRangef(pin, "key algorithm %q is excluded by jwt.Verifier.Algorithms", alg)
			}
			return
		}
	}
	if keyAlgorithms && len(allowed) > 1 {
		pass.ReportRangef(key, "set jwt.Key.Algorithm when allowing multiple algorithms")
	}
}
