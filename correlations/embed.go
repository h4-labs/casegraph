package correlations

import "embed"

// FS embeds the default multi-tool correlation YAML rules inside the casegraph binary.
//
//go:embed *.yaml
var FS embed.FS
