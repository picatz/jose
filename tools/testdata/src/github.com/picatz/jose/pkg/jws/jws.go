package jws

type Signature struct{}
type JSON struct{}

func (*Signature) Verify(any) error   { return nil }
func (*JSON) Verify(any) (int, error) { return 0, nil }
