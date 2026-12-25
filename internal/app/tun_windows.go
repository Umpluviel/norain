package app

import "norain.local/norain/internal/netplane"

func validateTUNPlatform(c netplane.TUNConfig) error { return netplane.ValidateWindowsTUN(c) }
