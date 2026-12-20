package jwtchain

type Policy struct{}

func (*Policy) Verify(any, string) (any, error)   { return nil, nil }
func (*Policy) VerifyChain(any, any) (any, error) { return nil, nil }
