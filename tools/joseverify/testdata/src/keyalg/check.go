package keyalg

import j "github.com/picatz/jose/pkg/jwt"

func migration(dynamic j.Algorithm, key j.Key) {
	_ = j.Verifier{
		Algorithms: []j.Algorithm{"RS256", "PS256"},
		Keys: j.Keys{
			{ID: "old"},                    // want "set jwt.Key.Algorithm"
			{ID: "current", Algorithm: ""}, // want "set jwt.Key.Algorithm"
			{ID: "old", Algorithm: "RS256"},
			{ID: "current", Algorithm: "PS256"},
			{Algorithm: dynamic},
			key,
		},
	}
	_ = j.Verifier{Algorithms: []j.Algorithm{"Ed25519"}, Keys: j.Keys{{ID: "current"}}}
	_ = j.Verifier{Algorithms: []j.Algorithm{"RS256", "RS256"}, Keys: j.Keys{{ID: "current"}}}
	_ = j.Verifier{Algorithms: []j.Algorithm{"RS256", dynamic}, Keys: j.Keys{{ID: "current"}}}
}
