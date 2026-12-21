package josekeys

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/analysis"
)

// Analyzer recognizes explicit JOSE map types and preserves import aliases.
var Analyzer = &analysis.Analyzer{
	Name: "josekeys",
	Doc:  "use named JOSE constants for claims, headers and JWK members",
	Run:  run,
}

const prefix = "github.com/picatz/jose/pkg/"

// Only consider known key names. Other string constants in the same
// package can have unrelated meanings, even when their values coincide.
var names = map[string]map[string]string{
	prefix + "jwt.ClaimsSet": {
		"iss": "Issuer", "sub": "Subject", "aud": "Audience", "exp": "ExpirationTime",
		"nbf": "NotBefore", "iat": "IssuedAt", "jti": "ID",
		"scope": "Scope", "client_id": "ClientID", "cnf": "Confirmation",
		"act": "Actor", "may_act": "MayAct",
	},
	prefix + "jwk.Key": {
		"kty": "KeyType", "use": "PublicKeyUse", "key_ops": "KeyOperations", "alg": "Algorithm", "kid": "KeyID",
		"crv": "Curve", "x": "X", "y": "Y", "n": "N", "e": "E", "k": "K", "d": "D", "pub": "Pub", "priv": "Priv",
		"x5u": "X509URL", "x5c": "X509CertificateChain", "x5t": "X509CertificateSHA1Thumbprint", "x5t#S256": "X509CertificateSHA256Thumbprint",
	},
	prefix + "header.Parameters": {
		"alg": "Algorithm", "kid": "KeyID", "typ": "Type", "cty": "ContentType",
		"crit": "Critical", "enc": "EncryptionAlgorithm", "jku": "JWKSetURL", "jwk": "JSONWebKey",
	},
}

func run(pass *analysis.Pass) (any, error) {
	for _, file := range pass.Files {
		if ast.IsGenerated(file) {
			continue
		}
		imports := make(map[*types.Package]*types.PkgName)
		for _, spec := range file.Imports {
			if pkg := pass.TypesInfo.PkgNameOf(spec); pkg != nil && pkg.Name() != "." && pkg.Name() != "_" {
				imports[pkg.Imported()] = pkg
			}
		}
		if len(imports) == 0 {
			continue
		}
		for node := range ast.Preorder(file) {
			switch n := node.(type) {
			case *ast.CompositeLit:
				for _, entry := range n.Elts {
					if pair, ok := entry.(*ast.KeyValueExpr); ok {
						check(pass, imports, n, pair.Key)
					}
				}
			case *ast.IndexExpr:
				check(pass, imports, n.X, n.Index)
			}
		}
	}
	return nil, nil
}

func check(pass *analysis.Pass, imports map[*types.Package]*types.PkgName, container, key ast.Expr) {
	lit, ok := key.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return
	}
	typ := pass.TypesInfo.TypeOf(container)
	if typ == nil {
		return
	}
	named, ok := types.Unalias(typ).(*types.Named)
	if !ok {
		return
	}
	pkg := named.Obj().Pkg()
	imp := imports[pkg]
	if imp == nil {
		return
	}
	keys := names[pkg.Path()+"."+named.Obj().Name()]
	if keys == nil {
		return
	}
	value := pass.TypesInfo.Types[lit].Value
	if value == nil {
		return
	}
	name := keys[constant.StringVal(value)]
	if name == "" {
		return
	}
	// Check the actual imported version and lexical scope before editing.
	obj, ok := pkg.Scope().Lookup(name).(*types.Const)
	if !ok || obj.Type() != types.Typ[types.UntypedString] || !constant.Compare(obj.Val(), token.EQL, value) {
		return
	}
	scope := pass.Pkg.Scope().Innermost(lit.Pos())
	if scope == nil {
		return
	}
	if _, visible := scope.LookupParent(imp.Name(), lit.Pos()); visible != imp {
		return
	}
	replacement := imp.Name() + "." + name
	pass.Report(analysis.Diagnostic{
		Pos: lit.Pos(), End: lit.End(), Message: "use " + replacement + " for this JOSE key",
		SuggestedFixes: []analysis.SuggestedFix{{
			Message:   "Replace literal with " + replacement,
			TextEdits: []analysis.TextEdit{{Pos: lit.Pos(), End: lit.End(), NewText: []byte(replacement)}},
		}},
	})
}
