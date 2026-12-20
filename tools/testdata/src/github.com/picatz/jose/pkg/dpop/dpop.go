package dpop

type Verifier struct{}

func (*Verifier) Verify(any, string, any) (any, error) { return nil, nil }
