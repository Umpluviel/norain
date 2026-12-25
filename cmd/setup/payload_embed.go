//go:build norain_setup && (windows || linux) && !norain_fixture

package main

import _ "embed"

//go:embed payload.bin
var payloadArchive []byte
