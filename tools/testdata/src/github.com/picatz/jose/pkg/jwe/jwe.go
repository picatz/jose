package jwe

type Decrypter struct{}

func (Decrypter) Decrypt(string) ([]byte, any, error)  { return nil, nil, nil }
func (Decrypter) DecryptMessage(any) ([]byte, error)   { return nil, nil }
func (Decrypter) DecryptJSON(any) ([]byte, int, error) { return nil, 0, nil }

func (Decrypter) DecryptJSONWithAAD(any, []byte) ([]byte, int, error) { return nil, 0, nil }
