package header_test

import (
	"errors"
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

// A missing optional field and an incorrectly typed field are different errors.
func ExampleGet_errors() {
	h := header.Parameters{header.KeyID: 42}
	_, err := header.Get[string](h, header.ContentType)
	fmt.Println(errors.Is(err, header.ErrParameterNotFound))
	_, err = header.Get[string](h, header.KeyID)
	fmt.Println(errors.Is(err, header.ErrInvalidParameterType))
	// Output:
	// true
	// true
}
