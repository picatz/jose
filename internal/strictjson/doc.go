// Package strictjson rejects JSON whose objects repeat a member name.
//
// RFC 7515 §4 lets a JOSE parser either reject duplicate Header Parameter
// names or keep the last one. Keeping the last one is what encoding/json
// does, but another implementation may keep the first, so the same bytes
// could mean "alg":"none" to one verifier and "alg":"ES256" to another.
// Rejecting duplicates removes that disagreement.
//
// https://www.rfc-editor.org/rfc/rfc7515.html#section-4
package strictjson
