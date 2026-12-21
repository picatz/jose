// Package joseverify checks for discarded verification and decryption
// errors, contradictory JWT verifier settings and parsed tokens passed
// to jwt.NewContext. The parsedclaims flag also reports direct reads of
// claims from jwt.Parse. The keyalg flag checks for missing algorithm pins
// on inline keys in multi-algorithm verifiers. No diagnostic has an
// automatic fix.
package joseverify
