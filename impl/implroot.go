package implroot

import "embed"

//go:embed all:*.go all:cmd all:internal
var FS embed.FS
