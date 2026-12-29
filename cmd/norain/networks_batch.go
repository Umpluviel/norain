package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/networks"
)

// This file is disposable and never stores an API credential. A new endpoint,
// profile identity or process invalidates a prior batch's ownership.
const batchFile = "networks-run.json"

type batchReceipt struct {
	Network, DeviceID, OwnerID, TokenDigest string
	PID                                     int
}

func receipt(row networkRow, ep endpoint) batchReceipt {
	return batchReceipt{Network: row.Name, DeviceID: row.DeviceID, OwnerID: row.OwnerID, TokenDigest: fmt.Sprintf("%x", sha256.Sum256([]byte(ep.Token))), PID: ep.PID}
}

// Never replace an unrelated file or a marker from a newer, unknown format.
func (d profile) readBatchReceipt() (batchReceipt, error) {
	var x batchReceipt
	path := d.path(batchFile)
	info, err := os.Lstat(path)
	if err != nil {
		return x, err
	}
	invalid := errors.New("无法识别 networks-run.json，已保留原文件并取消操作")
	if !info.Mode().IsRegular() || info.Size() > 4096 {
		return x, invalid
	}
	f, err := os.Open(path)
	if err != nil {
		return x, err
	}
	defer f.Close()
	decoder := json.NewDecoder(io.LimitReader(f, 4096))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&x) != nil || decoder.Decode(new(any)) != io.EOF || x.PID <= 0 || networks.Validate(x.Network) != nil {
		return x, invalid
	}
	for _, digest := range []string{x.DeviceID, x.OwnerID, x.TokenDigest} {
		if b, err := hex.DecodeString(digest); err != nil || len(b) != sha256.Size {
			return x, invalid
		}
	}
	return x, nil
}

func (d profile) batchOwns(row networkRow, ep endpoint) bool {
	x, err := d.readBatchReceipt()
	return err == nil && x == receipt(row, ep)
}

func batchArguments(args []string) ([]string, error) {
	if args[0] == "stop" {
		if len(args) != 1 {
			return nil, errors.New(networkCatalogUsage)
		}
		return nil, nil
	}
	f := flag.NewFlagSet("networks start", flag.ContinueOnError)
	loop := f.Bool("loopback", false, "仅回环")
	family := f.String("family", "", "数据地址族")
	if err := f.Parse(args[1:]); err != nil {
		return nil, err
	}
	if f.NArg() != 0 || *family != "" && *family != "4" && *family != "6" {
		return nil, errors.New(networkCatalogUsage)
	}
	var options []string
	if *loop {
		options = append(options, "-loopback")
	}
	if *family != "" {
		options = append(options, "-family", *family)
	}
	return options, nil
}

func (d profile) batchNetworks(ctx context.Context, args []string) error {
	options, err := batchArguments(args)
	if err != nil {
		return err
	}
	children, err := d.childNetworks()
	if err != nil {
		return err
	}
	var failures error
	for _, name := range slices.Sorted(maps.Keys(children)) {
		if ctx.Err() != nil {
			return errors.Join(ctx.Err(), failures)
		}
		child := children[name]
		row := child.describeNetwork(name)
		if args[0] == "start" {
			switch {
			case row.Online:
				fmt.Printf("%s 已经运行，保留原进程\n", name)
				continue
			case row.State == "invalid":
				failures = errors.Join(failures, fmt.Errorf("%s: %s", name, row.Error))
				continue
			case row.State != "member" && row.State != "owner":
				fmt.Printf("%s 未入网，已跳过\n", name)
				continue
			}
			if _, err := child.readBatchReceipt(); err != nil && !errors.Is(err, os.ErrNotExist) {
				failures = errors.Join(failures, fmt.Errorf("%s: %w", name, err))
				continue
			}
			err = child.launchBackground(options, func(ep endpoint) error {
				if err := identity.Write(child.path(batchFile), receipt(row, ep)); err != nil {
					// No receipt means future group stops cannot safely target this
					// process. Request graceful shutdown of exactly the child we created.
					return errors.Join(err, child.stopEndpoint(ep, ep.PID))
				}
				return nil
			})
		} else {
			if !row.Managed {
				fmt.Printf("%s 不属于正在运行的批次，已跳过\n", name)
				continue
			}
			ep, readErr := child.readEndpoint()
			if readErr != nil || !child.batchOwns(row, ep) {
				failures = errors.Join(failures, fmt.Errorf("%s 控制端点发生变化，取消停止", name))
				continue
			}
			err = child.stopEndpoint(ep, ep.PID)
		}
		if err != nil {
			failures = errors.Join(failures, fmt.Errorf("%s: %w", name, err))
		} else {
			fmt.Printf("%s %s OK\n", name, args[0])
		}
	}
	return failures
}
