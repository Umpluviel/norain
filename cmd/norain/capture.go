package main

import (
	"fmt"
	"os"

	"norain.local/norain/internal/networks"
)

// CheckCapturePeers concerns only profiles in this catalog. A legacy process
// may have running sockets that would follow new capture routes, so fail
// before changing host state. No token is sent to a neighboring profile.
func (d profile) CheckCapturePeers() error {
	base := d
	if parent, child := d.parentProfile(); child {
		base = parent
	}
	children, err := base.childNetworks()
	if err != nil {
		return err
	}
	children[networks.Default] = base
	self, err := os.Stat(string(d))
	if err != nil {
		return err
	}
	for name, peer := range children {
		info, err := os.Stat(string(peer))
		if err != nil {
			return err
		}
		if os.SameFile(self, info) {
			continue
		}
		ep, err := peer.readEndpoint()
		if os.IsNotExist(err) || err == nil && ep.PhysicalSockets {
			continue
		}
		if err == nil {
			if live, probeErr := peer.legacyRunning(); probeErr == nil && !live {
				continue
			}
		}
		return fmt.Errorf("网络 %s 正在运行旧核心或控制信息无法核实，请先正常退出该网络再启用系统代理", name)
	}
	return nil
}
