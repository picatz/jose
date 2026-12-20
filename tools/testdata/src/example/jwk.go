package example

import k "github.com/picatz/jose/pkg/jwk"

type Key = k.Key

func read(key Key) {
	_ = Key{"kty": "AKP"} // want "use k.KeyType"
	_ = key["kid"]        // want "use k.KeyID"
	_ = key["pub"]        // want "use k.Pub"
	_ = key["priv"]
	_ = key["custom"]
	_ = map[string]any{"kid": "one"}
	k := 1
	_ = k
	_ = key["kid"]
}
