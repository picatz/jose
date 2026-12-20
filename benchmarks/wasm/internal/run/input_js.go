package run

import "syscall/js"

func input() string { return js.Global().Get("fixtures").String() }
