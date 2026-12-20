# josevet

An experimental Go vet tool for users of github.com/picatz/jose. This separate
module keeps the analysis dependencies out of applications using JOSE.

## Try it

Use Go 1.26 or later. Build from this directory with the same Go toolchain
you use for your project.

    go test ./...
    mkdir -p "$HOME/go/bin"
    go build -o "$HOME/go/bin/josevet" ./cmd/josevet

From the project you want to check, run

    go vet -vettool="$HOME/go/bin/josevet" ./...

This runs only the selected vet tool. Keep running regular Go vet as well.
To apply suggestions in a clean working tree and review the changes, run

    "$HOME/go/bin/josevet" -fix ./...
    git diff
    go test ./...

## joseassert

A single-value assertion such as `claims[jwt.Subject].(string)` panics
when the value is absent or has another type. Check it explicitly.

```go
sub, ok := claims[jwt.Subject].(string)
if !ok || sub == "" {
    return errors.New("missing or invalid subject")
}
```

The check covers direct lookups on `jwt.ClaimsSet`, `header.Parameters` and `jwk.Key`,
including aliases. It skips two-value assertions, type switches and generated
code. It does not follow values through assignments or decide whether a claim
is required. There is no automatic fix for this diagnostic.

## josekeys

The analyzer suggests named constants for selected string keys in
`jwt.ClaimsSet`, `header.Parameters` and `jwk.Key` literals and index expressions.
For example, it changes claims["iss"] to claims[jwt.Issuer] when the
imported package defines that exact string as an untyped constant.
It respects import aliases and skips generated files, shadowed imports,
unrecognized keys and ordinary maps.

These are readability suggestions. The tool does not evaluate security
policy, validate tokens or change algorithm values. Raw keys can be
appropriate in independent protocol test vectors. Review each change.

To include either check in another analysis driver, register `josekeys.Analyzer`
or `joseassert.Analyzer`.
The tests use analysistest.RunWithSuggestedFixes and golden files.
