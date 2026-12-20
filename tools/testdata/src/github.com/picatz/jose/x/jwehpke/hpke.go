package jwehpke

type Suite struct{}

func (Suite) Decrypt(any, string) ([]byte, error)             { return nil, nil }
func (Suite) DecryptJSON(any, []byte, []byte) ([]byte, error) { return nil, nil }
