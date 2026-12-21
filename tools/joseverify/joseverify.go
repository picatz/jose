package joseverify

import (
	"go/ast"
	"go/constant"
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/types/typeutil"
)

// Analyzer checks explicit JOSE verification decisions.
var Analyzer = &analysis.Analyzer{
	Name: "joseverify",
	Doc:  "check for discarded JOSE verification errors and unchecked JWT trust decisions",
	Run:  run,
}

var parsedClaims bool

func init() {
	Analyzer.Flags.BoolVar(&parsedClaims, "parsedclaims", false, "report direct reads of claims from jwt.Parse")
}

const root = "github.com/picatz/jose/"
const jwtPath = root + "pkg/jwt"

func run(pass *analysis.Pass) (any, error) {
	for _, file := range pass.Files {
		if ast.IsGenerated(file) {
			continue
		}
		parsed := parsedTokens(pass.TypesInfo, file)
		for node := range ast.Preorder(file) {
			switch n := node.(type) {
			case *ast.ExprStmt:
				discarded(pass, n.X)
			case *ast.GoStmt:
				discarded(pass, n.Call)
			case *ast.DeferStmt:
				discarded(pass, n.Call)
			case *ast.AssignStmt:
				for i, lhs := range n.Lhs {
					if id, ok := ast.Unparen(lhs).(*ast.Ident); ok && id.Name == "_" {
						blank(pass, n.Rhs, i, len(n.Lhs))
					}
				}
			case *ast.ValueSpec:
				for i, id := range n.Names {
					if id.Name == "_" {
						blank(pass, n.Values, i, len(n.Names))
					}
				}
			case *ast.CompositeLit:
				policy(pass, n)
			case *ast.CallExpr:
				if len(n.Args) == 2 && parsed[variable(pass.TypesInfo, n.Args[1])] && jwtFunc(pass.TypesInfo, n, "NewContext") {
					pass.ReportRangef(n.Args[1], "jwt.Parse does not verify tokens; verify before passing a token to jwt.NewContext")
				}
			case *ast.SelectorExpr:
				if parsedClaims && n.Sel.Name == "Claims" && parsed[variable(pass.TypesInfo, n.X)] {
					pass.ReportRangef(n, "claims from jwt.Parse are unverified; verify before trusting claims")
				}
			}
		}
	}
	return nil, nil
}

// For a tuple assignment the error is last. Independent calls can also
// appear together on the right hand side.
func blank(pass *analysis.Pass, rhs []ast.Expr, index, count int) {
	switch {
	case len(rhs) == count:
		discarded(pass, rhs[index])
	case len(rhs) == 1 && index == count-1:
		discarded(pass, rhs[0])
	}
}

func discarded(pass *analysis.Pass, expr ast.Expr) {
	call, ok := ast.Unparen(expr).(*ast.CallExpr)
	if !ok {
		return
	}
	fn := typeutil.StaticCallee(pass.TypesInfo, call)
	if fn == nil || fn.Pkg() == nil {
		return
	}
	sig := fn.Signature()
	results := sig.Results()
	if results.Len() == 0 || !types.Identical(results.At(results.Len()-1).Type(), types.Universe.Lookup("error").Type()) {
		return
	}
	name := fn.Name()
	if recv := sig.Recv(); recv != nil {
		typ := types.Unalias(recv.Type())
		if p, ok := typ.(*types.Pointer); ok {
			typ = types.Unalias(p.Elem())
		}
		named, ok := typ.(*types.Named)
		if !ok {
			return
		}
		name = named.Obj().Name() + "." + name
	}
	switch fn.Pkg().Path() + "." + name {
	case jwtPath + ".Verifier.Verify", jwtPath + ".TypedVerifier.Verify", jwtPath + ".TypedVerifier.VerifyBearer", jwtPath + ".VerifyAs",
		jwtPath + "/jwthttp.VerifyAuthorization",
		root + "pkg/jws.Signature.Verify", root + "pkg/jws.JSON.Verify",
		root + "pkg/dpop.Verifier.Verify",
		root + "pkg/jwtchain.Policy.Verify", root + "pkg/jwtchain.Policy.VerifyChain",
		root + "pkg/jwe.Decrypter.Decrypt", root + "pkg/jwe.Decrypter.DecryptMessage", root + "pkg/jwe.Decrypter.DecryptJSON",
		root + "pkg/jwe.Decrypter.DecryptJSONWithAAD",
		root + "x/jwehpke.Suite.Decrypt", root + "x/jwehpke.Suite.DecryptJSON":
		pass.ReportRangef(call, "discarded error from %s.%s", fn.Pkg().Name(), name)
	}
}

func policy(pass *analysis.Pass, lit *ast.CompositeLit) {
	typ := pass.TypesInfo.TypeOf(lit)
	if typ == nil {
		return
	}
	named, ok := types.Unalias(typ).(*types.Named)
	if !ok || named.Obj().Name() != "Verifier" || named.Obj().Pkg() == nil || named.Obj().Pkg().Path() != jwtPath {
		return
	}
	checkAlgorithms(pass, lit)
	fields := make(map[string]ast.Expr)
	for _, el := range lit.Elts {
		if kv, ok := el.(*ast.KeyValueExpr); ok {
			if key, ok := kv.Key.(*ast.Ident); ok {
				fields[key.Name] = kv.Value
			}
		}
	}
	enabled := func(name string) bool {
		flag := pass.TypesInfo.Types[fields[name]].Value
		return flag != nil && flag.Kind() == constant.Bool && constant.BoolVal(flag)
	}
	if enabled("RequireAccessToken") {
		for _, name := range []string{"AnyIssuer", "AnyAudience", "AllowNoExpiry"} {
			if enabled(name) {
				pass.ReportRangef(fields[name], "%s conflicts with RequireAccessToken", name)
			}
		}
		if expr := fields["Types"]; expr != nil {
			if _, literal := ast.Unparen(expr).(*ast.CompositeLit); literal {
				pass.ReportRangef(expr, "RequireAccessToken requires nil Types")
			}
		}
		return
	}
	for _, field := range []string{"Issuer", "Audience"} {
		skip := fields["Any"+field]
		value := pass.TypesInfo.Types[fields[field]].Value
		if !enabled("Any" + field) {
			continue
		}
		if value != nil && value.Kind() == constant.String && constant.StringVal(value) != "" {
			pass.ReportRangef(skip, "Any%s disables the configured %s check", field, field)
		}
	}
}
