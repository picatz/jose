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

## joseverify

Check the error before using a token, grant or decrypted message. For
typed application claims, see the [executable VerifyAs example](../pkg/jwt/typed_test.go).

This check reports

- direct verification and decryption calls that discard the error, including
  `claims, _ := jwt.VerifyAs[Claims](ctx, v, raw)`
- `jwt.Verifier` literals where a constant `AnyIssuer: true` or
  `AnyAudience: true` disables a nonempty constant issuer or audience
- literal conflicts between `RequireAccessToken: true` and issuer, audience,
  expiration or type settings
- tokens bound directly from `jwt.Parse` and passed to `jwt.NewContext`

For inline `jwt.Keys`, the check also reports a key pinned to an algorithm
excluded by an explicit constant `Verifier.Algorithms` list. With one
algorithm, a fixed key can omit its pin. During a [migration](../pkg/jwt/algorithm_example_test.go),
check for missing pins with

    go vet -vettool="$HOME/go/bin/josevet" -joseverify -joseverify.keyalg ./...

This option asks for a pin on each inline key when the list contains
multiple distinct nonempty algorithms, even across different key types.
Both checks skip dynamic policies, positional keys and custom key sources.
They cannot determine which algorithm you intended to trust.

To review direct access to parsed claims as well, run

    go vet -vettool="$HOME/go/bin/josevet" -joseverify -joseverify.parsedclaims ./...

This extra check is opt-in because inspecting unverified data can be
intentional. The analyzer skips generated files and does not follow calls
through wrappers or interfaces. It tracks local parsed tokens only when
the variable is never reassigned or addressed. It cannot tell whether a
saved error is handled correctly. No fixes are applied automatically.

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

OAuth claim names include `client_id`, `scope`, `cnf`, `act` and `may_act`.
These are readability suggestions. The tool does not evaluate security
policy, validate tokens or change algorithm values. Raw keys can be
appropriate in independent protocol test vectors. Review each change.

## Other drivers

Register `joseverify.Analyzer`, `joseassert.Analyzer` or `josekeys.Analyzer`
with your analysis driver.
