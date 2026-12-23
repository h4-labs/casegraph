package skills

import "embed"

// FS embeds the default YAML skill specifications inside the casegraph binary.
//
//go:embed *.yaml
var FS embed.FS
