//go:build windows && norain_setup && !norain_fixture

package main

import _ "embed"

//go:embed settings.bin
var settingsImage []byte
