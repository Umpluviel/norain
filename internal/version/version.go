// Package version identifies the Norain release independently of wire protocols.
package version

const Current = "3.0.0-dev.8"
const Previous = "1.0.0-rc3"
const Prefix = "norain-" + Current + "-"

// Programs lists the portable release. Windows setup also installs the desktop program with the client.
func Programs() []string { return []string{"norain", "norain-server", "norains", "norain-desktop"} }

const Product = "Norain " + Current
