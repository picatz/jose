//go:build !js

package run

import (
	"io"
	"os"
)

func input() string {
	b, err := io.ReadAll(os.Stdin)
	if err != nil {
		panic(err)
	}
	return string(b)
}
