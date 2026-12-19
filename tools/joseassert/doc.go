// Package joseassert reports single-value type assertions on direct JWT
// claim and JOSE header lookups. A missing or mistyped value can panic.
//
// Use a two-value assertion or a type switch and decide how the application
// should handle an unexpected value. The analyzer suggests no automatic fix.
package joseassert
