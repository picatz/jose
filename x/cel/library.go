package josecel

import (
	"strings"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/common/types/traits"

	"github.com/picatz/jose/pkg/jwa"
)

// Library registers pure functions under the jose namespace. Algorithm
// predicates classify names. They do not express an application allowlist.
func Library() cel.EnvOption { return cel.Lib(library{}) }

type library struct{}

func (library) LibraryName() string                 { return "picatz.jose.v1" }
func (library) ProgramOptions() []cel.ProgramOption { return nil }
func (library) CompileOptions() []cel.EnvOption {
	predicate := func(name string, test func(string) bool) cel.EnvOption {
		return cel.Function("jose."+name, cel.Overload("jose_"+name, []*cel.Type{cel.StringType}, cel.BoolType,
			cel.UnaryBinding(func(v ref.Val) ref.Val { return types.Bool(test(string(v.(types.String)))) })))
	}
	pair := []*cel.Type{cel.StringType, cel.StringType}
	return []cel.EnvOption{
		predicate("isAsymmetricSignature", func(s string) bool { return jwa.IsAsymmetricSignature(jwa.Algorithm(s)) }),
		predicate("isKeyManagement", func(s string) bool { return jwa.Algorithm(s).IsKeyManagement() }),
		predicate("isContentEncryption", func(s string) bool { return jwa.ContentEncryption(s).IsContentEncryption() }),
		cel.Function("jose.hasScope", cel.Overload("jose_scope", pair, cel.BoolType, cel.BinaryBinding(hasScope))),
		cel.Function("jose.hasAudience",
			cel.Overload("jose_aud_string", pair, cel.BoolType, cel.BinaryBinding(hasAudience)),
			cel.Overload("jose_aud_list", []*cel.Type{cel.ListType(cel.StringType), cel.StringType}, cel.BoolType, cel.BinaryBinding(hasAudience))),
	}
}

func hasAudience(value, want ref.Val) ref.Val {
	if want == types.String("") {
		return types.NewErr("empty audience")
	}
	if s, ok := value.(types.String); ok {
		return s.Equal(want)
	}
	list, ok := value.(traits.Lister)
	if !ok {
		return types.NoSuchOverloadErr()
	}
	n, ok := list.Size().(types.Int)
	if !ok || n > 256 {
		return types.NewErr("invalid audience list")
	}
	found := false
	for i := range n {
		s, ok := list.Get(i).(types.String)
		if !ok {
			return types.NewErr("invalid audience")
		}
		found = found || s == want
	}
	return types.Bool(found)
}

// RFC 6749 section 3.3. Validate the whole list even after a match.
func hasScope(value, want ref.Val) ref.Val {
	raw := string(value.(types.String))
	token := string(want.(types.String))
	if len(raw) > 16384 || strings.Contains(token, " ") || token == "" {
		return types.NewErr("invalid scope")
	}
	found := false
	for s := range strings.SplitSeq(raw, " ") {
		if s == "" {
			return types.NewErr("invalid scope")
		}
		for i := 0; i < len(s); i++ {
			if s[i] < 0x21 || s[i] > 0x7e || s[i] == '"' || s[i] == '\\' {
				return types.NewErr("invalid scope")
			}
		}
		found = found || s == token
	}
	return types.Bool(found)
}
