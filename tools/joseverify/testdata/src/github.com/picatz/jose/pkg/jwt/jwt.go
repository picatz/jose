package jwt

type Verifier struct {
	Algorithms []Algorithm
	Keys       any
}
type Algorithm string
type Keys []Key
type Key struct {
	ID        string
	Algorithm Algorithm
	Public    any
}
