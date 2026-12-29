package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"

	"norain.local/norain/internal/controlowner"
	"norain.local/norain/internal/instancelock"
	"norain.local/norain/internal/networks"
)

func (d profile) childNetworks() (map[string]profile, error) {
	children, err := networks.Children(string(d))
	if err != nil {
		return nil, err
	}
	out := make(map[string]profile, len(children))
	for name, folder := range children {
		out[name] = profile(folder)
	}
	return out, nil
}

func (d profile) selectNetwork(name string) (profile, error) {
	if name == "" || name == networks.Default {
		return d, nil
	}
	if err := networks.Validate(name); err != nil {
		return "", err
	}
	if err := networks.CheckRoot(string(d)); err != nil {
		return "", err
	}
	children, err := d.childNetworks()
	if err != nil {
		return "", err
	}
	child, ok := children[name]
	if !ok {
		return "", errors.New("未找到该网络，请核对名称及大小写，或先执行 networks add")
	}
	return child, nil
}

const networkCatalogUsage = "用法 norain3 networks add <名称> | list [-json] | status [-json] | start [-loopback] [-family 4|6] | stop"

func (d profile) networks(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New(networkCatalogUsage)
	}
	if err := networks.CheckRoot(string(d)); err != nil {
		return err
	}
	switch args[0] {
	case "add":
		if len(args) != 2 {
			return errors.New(networkCatalogUsage)
		}
		if err := networks.Validate(args[1]); err != nil {
			return err
		}
		if err := d.locked(func() error { return networks.Add(string(d), args[1]) }); err != nil {
			return err
		}
		fmt.Printf("已添加独立网络 %s，请使用 -network %s network create 或 request 完成入网。\n", args[1], args[1])
		return nil
	case "list", "status":
		if len(args) > 2 || len(args) == 2 && args[1] != "-json" {
			return errors.New(networkCatalogUsage)
		}
		rows, err := d.networkRows()
		if err != nil {
			return err
		}
		if len(args) == 2 {
			return json.NewEncoder(os.Stdout).Encode(rows)
		}
		for _, row := range rows {
			fmt.Printf("%-16s %-8s online=%t managed=%t device=%s ip=%s version=%d %s\n", row.Name, row.State, row.Online, row.Managed, row.Device, row.IP, row.RosterVersion, row.Error)
		}
		return nil
	case "start", "stop":
		return d.batchNetworks(ctx, args)
	default:
		return errors.New(networkCatalogUsage)
	}
}

type networkRow struct {
	Name          string `json:"name"`
	State         string `json:"state"`
	Online        bool   `json:"online"`
	Managed       bool   `json:"managed"`
	Device        string `json:"device"`
	IP            string `json:"ip"`
	OwnerID       string `json:"owner_id"`
	DeviceID      string `json:"device_id"`
	RosterVersion uint64 `json:"roster_version"`
	Error         string `json:"error"`
}

func (d profile) networkRows() ([]networkRow, error) {
	children, err := d.childNetworks()
	if err != nil {
		return nil, err
	}
	names := append([]string{networks.Default}, slices.Sorted(maps.Keys(children))...)
	children[networks.Default] = d
	rows := make([]networkRow, 0, len(names))
	for _, name := range names {
		rows = append(rows, children[name].describeNetwork(name))
	}
	return rows, nil
}

func (d profile) describeNetwork(name string) networkRow {
	row := networkRow{Name: name, State: "invalid"}
	ep, err := d.readEndpoint()
	if err == nil {
		if actual, e := controlowner.PID(ep.Addr); e == nil {
			if ep.PID == 0 {
				row.Online = true
			} else if busy, e := instancelock.Busy(string(d)); e == nil && busy && ep.PID == actual {
				row.Online = true
			}
		}
	}
	k, err := d.keys()
	if os.IsNotExist(err) && d.canInitialize() == nil {
		row.State = "empty"
		return row
	}
	if err != nil {
		row.Error = "缺少原设备密钥或设备密钥无效"
		return row
	}
	row.Device, row.DeviceID = k.Device.Name, k.Device.ID()
	r, err := d.read()
	if os.IsNotExist(err) {
		row.State = "pending"
		return row
	}
	if err != nil {
		row.Error = "无法验证签名成员表或历史版本"
		return row
	}
	row.OwnerID, row.RosterVersion = r.Owner(), r.Version
	m, ok := r.Find(row.DeviceID)
	if !ok {
		row.State = "revoked"
		row.Error = "本机不在有效成员表中"
		return row
	}
	if !slices.Equal(m.WireKey, k.Device.WireKey) || m.Name != row.Device {
		row.Error = "设备与签名成员表不匹配"
		return row
	}
	row.IP = m.IP.String()
	row.State = "member"
	if row.OwnerID == row.DeviceID {
		row.State = "owner"
	}
	if row.Online && ep.PID > 0 && name != networks.Default {
		row.Managed = d.batchOwns(row, ep)
	}
	return row
}
