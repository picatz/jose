package jwthttp_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/picatz/jose/pkg/jwt/jwthttp"
)

// BearerToken extracts the credential. The server still needs to verify it.
func ExampleBearerToken() {
	req := httptest.NewRequest(http.MethodGet, "https://api.example/profile", nil)
	jwthttp.SetBearerToken(req, "header.payload.signature")
	compact, err := jwthttp.BearerToken(req)
	if err != nil {
		panic(err)
	}
	fmt.Println(compact == "header.payload.signature")
	// Output: true
}
