package proxy

import "os/exec"

func FinishRecovery() error {
	if _, err := exec.LookPath("resolvectl"); err == nil {
		if _, err = command("resolvectl", "status"); err == nil {
			_, err = command("resolvectl", "flush-caches")
			return err
		}
	}
	return nil
}

func OrphanDNS(confirm func(string, string) bool) error { return nil }
