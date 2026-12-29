package proxy

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// The TUN is created for this process. Refuse to overwrite an existing
// per-link configuration, even if a previous application wrote our values.
// An unqualified resolvectl revert would also discard DNSSEC, mDNS and
// unrelated link properties.
func configureResolved(dev net.Interface, dns string, run func(...string) (string, error)) (func() error, error) {
	index := strconv.Itoa(dev.Index)
	query := func(field string) (string, error) {
		out, err := run("resolvectl", field, index)
		if err != nil {
			return "", err
		}
		label, value, ok := strings.Cut(out, ":")
		if !ok || !strings.HasSuffix(label, " "+index+" ("+dev.Name+")") || strings.ContainsAny(value, "\r\n") {
			return "", errors.New("无法确认虚拟网卡 DNS 配置归属")
		}
		return strings.TrimSpace(value), nil
	}
	change := func(field, value string) error {
		_, err := run("resolvectl", field, index, value)
		return err
	}
	for _, field := range []string{"dns", "domain"} {
		v, err := query(field)
		if err != nil {
			return nil, err
		}
		if v != "" {
			return nil, fmt.Errorf("虚拟网卡已有 %s 设置，请核对后再接管", field)
		}
	}
	type setting struct{ field, value string }
	var owned []setting
	undo := func() error {
		for len(owned) > 0 {
			entry := owned[len(owned)-1]
			v, err := query(entry.field)
			if err != nil {
				return err
			}
			if v == entry.value {
				if err = change(entry.field, ""); err != nil {
					return err
				}
			}
			owned = owned[:len(owned)-1]
		}
		return nil
	}
	for _, entry := range []setting{{"dns", dns}, {"domain", "~."}} {
		owned = append(owned, entry)
		if err := change(entry.field, entry.value); err != nil {
			if cleanup := undo(); cleanup != nil {
				return undo, errors.Join(err, cleanup)
			}
			return nil, err
		}
	}
	return undo, nil
}
