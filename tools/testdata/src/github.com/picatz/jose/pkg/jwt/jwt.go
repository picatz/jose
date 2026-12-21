package jwt

type ClaimsSet map[string]any

const Issuer = "iss"
const Subject = "sub"
const ID = "different"

const Scope = "scope"
const ClientID = "client_id"
const Confirmation = "cnf"
const Actor = "act"
const MayAct = "may_act"

type Verifier struct {
	RequireAccessToken, AllowNoExpiry bool
	Types                             []string
	Issuer, Audience                  string
	AnyIssuer, AnyAudience            bool
}
type Token struct{ Claims ClaimsSet }

func (*Verifier) Verify(any, string) (*Token, error)    { return nil, nil }
func VerifyAs[T any](any, *Verifier, string) (T, error) { var t T; return t, nil }
func Parse(string) (*Token, error)                      { return nil, nil }
func NewContext(any, *Token) any                        { return nil }

type TypedVerifier[T any] struct{}

func (TypedVerifier[T]) Verify(any, string) (T, error)       { var t T; return t, nil }
func (TypedVerifier[T]) VerifyBearer(any, string) (T, error) { var t T; return t, nil }
