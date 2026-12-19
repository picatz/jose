package header_test

import (
	"fmt"

	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
)

func ExampleGet() {
	h := header.Parameters{header.Algorithm: jwa.ES256, header.KeyID: "signing-1"}
	kid, err := header.Get[string](h, header.KeyID)
	if err != nil {
		panic(err)
	}
	fmt.Println(kid)
	// Output: signing-1
}
