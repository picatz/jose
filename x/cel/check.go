package josecel

import (
	"context"
	"errors"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"

	"github.com/picatz/jose/pkg/jwt"
)

// ErrDenied indicates that the policy evaluated to false.
var ErrDenied = errors.New("josecel: policy denied")

// ErrEvaluation indicates a failed evaluation, including budget exhaustion.
// The error omits claim values.
var ErrEvaluation = errors.New("josecel: policy evaluation failed")

// Compile type-checks a trusted boolean expression once. The returned
// check exposes project(c) as claims, a map(string, dyn). Project must be
// concurrency-safe and return bounded, CEL-compatible values. Use explicit
// integer types when projecting IDs. Only a true result passes.
func Compile[T any](expression string, project func(T) map[string]any) (jwt.ClaimCheck[T], error) {
	if project == nil {
		return nil, errors.New("josecel: nil projection")
	}
	env, err := cel.NewEnv(Library(), cel.ParserExpressionSizeLimit(4096), cel.ParserRecursionLimit(64),
		cel.Variable("claims", cel.MapType(cel.StringType, cel.DynType)))
	if err != nil {
		return nil, err
	}
	ast, issues := env.Compile(expression)
	if err := issues.Err(); err != nil {
		return nil, err
	}
	if !ast.OutputType().IsExactType(cel.BoolType) {
		return nil, errors.New("josecel: policy must return bool")
	}
	program, err := env.Program(ast, cel.CostLimit(10000), cel.InterruptCheckFrequency(32))
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, c T) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		claims := project(c)
		if claims == nil {
			return ErrEvaluation
		}
		result, _, err := program.ContextEval(ctx, map[string]any{"claims": claims})
		if canceled := ctx.Err(); canceled != nil {
			return canceled
		}
		if err != nil {
			return ErrEvaluation
		}
		switch result {
		case types.True:
			return nil
		case types.False:
			return ErrDenied
		default:
			return ErrEvaluation
		}
	}, nil
}
