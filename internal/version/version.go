// Package version identifies the Norain release independently of wire protocols.
package version

const Current = "1.0.0-rc2"
const Previous = "1.0.0-rc1"
const Prefix = "norain-" + Current + "-"

// Programs lists the portable release. Setup maintains only the three console programs.
func Programs() []string { return []string{"norain", "norain-server", "norains", "norain-desktop"} }

const Product = "Norain " + Current
