//go:build !go1.27 || fips140v1.0

package akp

import "crypto"

func GenerateKey(string) (crypto.Signer, error) { return nil, ErrKey }

const Available = false

func PublicKeySize(string) int { return 0 }

func Parse(string, []byte, []byte) (any, error) { return nil, ErrKey }
func Algorithm(any) string                      { return "" }
func Encode(any) (string, []byte)               { return "", nil }
func Sign(string, any, []byte) ([]byte, error)  { return nil, ErrKey }
func Verify(string, any, []byte, []byte) error  { return ErrKey }
