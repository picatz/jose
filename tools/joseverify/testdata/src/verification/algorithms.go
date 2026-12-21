package verification

import jwt "github.com/picatz/jose/pkg/jwt"

type fixed = jwt.Keys
type otherKeys []jwt.Key

const rsa jwt.Algorithm = "RS256"
const pss jwt.Algorithm = "PS256"

func algorithms(dynamic jwt.Algorithm, source jwt.Keys, list []jwt.Algorithm) {
	_ = jwt.Verifier{
		Algorithms: []jwt.Algorithm{0: rsa, 1: pss},
		Keys: fixed{
			{Algorithm: rsa},
			{Algorithm: pss},
			{Algorithm: dynamic},
			{ID: "unbound"},
			4: jwt.Key{Algorithm: "Ed" + "25519"}, // want "key algorithm .Ed25519. is excluded"
		},
	}
	_ = &jwt.Verifier{Keys: jwt.Keys{{Algorithm: rsa}}, Algorithms: []jwt.Algorithm{}}                   // want "key algorithm .RS256. is excluded"
	_ = jwt.Verifier{Algorithms: []jwt.Algorithm{"ML-DSA-65"}, Keys: jwt.Keys{{Algorithm: "ML-DSA-44"}}} // want "key algorithm .ML-DSA-44. is excluded"
	_ = jwt.Verifier{Algorithms: []jwt.Algorithm{pss, dynamic}, Keys: jwt.Keys{{Algorithm: rsa}}}
	_ = jwt.Verifier{Algorithms: list, Keys: jwt.Keys{{Algorithm: rsa}}}
	_ = jwt.Verifier{Keys: jwt.Keys{{Algorithm: rsa}}}
	_ = jwt.Verifier{Algorithms: []jwt.Algorithm{pss}, Keys: source}
	_ = jwt.Verifier{Algorithms: []jwt.Algorithm{pss}, Keys: otherKeys{{Algorithm: rsa}}}
}
