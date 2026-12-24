package nrp

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

func (n *Node) peersPath() string { return filepath.Join(n.Home, "peers.json") }

// ReadStaticPeers returns persisted direct peer addresses for S-less P2P connectivity.
func (n *Node) ReadStaticPeers() ([]Address, error) {
	b, err := os.ReadFile(n.peersPath())
	if os.IsNotExist(err) {
		return []Address{}, nil
	}
	if err != nil {
		return nil, err
	}
	var list []Address
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, errors.New("INVALID_SETTINGS")
	}
	return list, nil
}

// AddStaticPeer persists a direct peer (e.g. C2@2.2.2.2:39101) so nodes can connect without any S1.
func (n *Node) AddStaticPeer(addrText string) ([]Address, error) {
	a, err := ParseAddress(addrText)
	if err != nil {
		return nil, err
	}
	if a.Device == n.Device {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	list, err := n.ReadStaticPeers()
	if err != nil {
		return nil, err
	}
	replaced := false
	for i := range list {
		if list[i].Device == a.Device {
			list[i] = a
			replaced = true
			break
		}
	}
	if !replaced {
		list = append(list, a)
	}
	slices.SortFunc(list, func(x, y Address) int { return strings.Compare(x.Device, y.Device) })
	if err := Save(n.peersPath(), list); err != nil {
		return nil, err
	}
	return list, nil
}

func (n *Node) RemoveStaticPeer(device string) ([]Address, error) {
	list, err := n.ReadStaticPeers()
	if err != nil {
		return nil, err
	}
	out := make([]Address, 0, len(list))
	for _, a := range list {
		if a.Device != device {
			out = append(out, a)
		}
	}
	if err := Save(n.peersPath(), out); err != nil {
		return nil, err
	}
	return out, nil
}
