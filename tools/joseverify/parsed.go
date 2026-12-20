package joseverify

import (
	"go/ast"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/types/typeutil"
)

func variable(info *types.Info, e ast.Expr) types.Object {
	if id, ok := ast.Unparen(e).(*ast.Ident); ok {
		return info.ObjectOf(id)
	}
	return nil
}

func jwtFunc(info *types.Info, call *ast.CallExpr, name string) bool {
	fn := typeutil.StaticCallee(info, call)
	return fn != nil && fn.Pkg() != nil && fn.Pkg().Path() == jwtPath && fn.Signature().Recv() == nil && fn.Name() == name
}

// Track only direct bindings. Drop a binding if the variable may have
// been reassigned, including through its address or a captured variable.
func parsedTokens(info *types.Info, file *ast.File) map[types.Object]bool {
	parsed := make(map[types.Object]bool)
	record := func(lhs ast.Expr, rhs []ast.Expr) {
		if len(rhs) != 1 {
			return
		}
		id, ok := lhs.(*ast.Ident)
		if !ok || info.Defs[id] == nil || id.Name == "_" {
			return
		}
		call, ok := ast.Unparen(rhs[0]).(*ast.CallExpr)
		if ok && info.Defs[id].Parent() != info.Defs[id].Pkg().Scope() && jwtFunc(info, call, "Parse") {
			parsed[info.Defs[id]] = true
		}
	}
	for node := range ast.Preorder(file) {
		switch n := node.(type) {
		case *ast.AssignStmt:
			for _, lhs := range n.Lhs {
				delete(parsed, variable(info, lhs))
			}
			if len(n.Lhs) == 2 {
				record(n.Lhs[0], n.Rhs)
			}
		case *ast.ValueSpec:
			if len(n.Names) == 2 {
				record(n.Names[0], n.Values)
			}
		case *ast.RangeStmt:
			delete(parsed, variable(info, n.Key))
			delete(parsed, variable(info, n.Value))
		case *ast.UnaryExpr:
			if n.Op == token.AND {
				delete(parsed, variable(info, n.X))
			}
		}
	}
	return parsed
}
