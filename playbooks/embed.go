package playbooks

import "embed"

// FS embeds curated multi-tool workflow playbooks.
//
//go:embed *.yaml
var FS embed.FS
