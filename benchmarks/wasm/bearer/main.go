package main

import (
	"net/http"
	"slices"

	"github.com/picatz/jose/benchmarks/wasm/internal/run"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jwt"
	"github.com/picatz/jose/pkg/jwt/jwthttp"
)

func main() { run.Main(verifier) }

type claims struct {
	Subject string   `json:"sub"`
	Roles   []string `json:"roles"`
}

type response struct {
	header http.Header
	status int
}

func (w *response) Header() http.Header         { return w.header }
func (w *response) WriteHeader(status int)      { w.status = status }
func (w *response) Write(b []byte) (int, error) { return len(b), nil }

func verifier(name string, key any) run.Verify {
	alg := jwa.Algorithm(name)
	v := jwt.TypedVerifier[claims]{Verifier: &jwt.Verifier{
		Issuer: run.Issuer, Audience: run.Audience, Leeway: run.Leeway,
		Algorithms: []jwa.Algorithm{alg},
		Keys:       jwt.Keys{{ID: "current", Algorithm: alg, Public: key}},
	}}
	h := jwthttp.RequireBearer(v, func(w http.ResponseWriter, r *http.Request, c claims) {
		if c.Subject == "" || !slices.Contains(c.Roles, "reader") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	r, err := http.NewRequest(http.MethodGet, "https://api.example/orders", nil)
	if err != nil {
		panic(err)
	}
	w := &response{header: make(http.Header)}
	return func(raw string) bool {
		clear(w.header)
		w.status = 0
		jwthttp.SetBearerToken(r, raw)
		h.ServeHTTP(w, r)
		return w.status == http.StatusNoContent
	}
}
