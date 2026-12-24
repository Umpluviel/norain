package nrp

const keyStorage = "linux-owner-only"

func protectKey(b []byte) ([]byte, error)   { return append([]byte(nil), b...), nil }
func unprotectKey(b []byte) ([]byte, error) { return append([]byte(nil), b...), nil }
