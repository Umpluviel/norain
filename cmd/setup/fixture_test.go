//go:build norain_setup && norain_fixture && (windows || linux)

package main

// Test-only stand-ins. The release build still requires both real embeds on
// Windows and the pinned archive on Linux. No test payload passes the pin.
var payloadArchive []byte
var settingsImage = []byte("settings fixture")
