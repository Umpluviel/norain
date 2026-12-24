//go:build linux && norain_guest && norain_cross

package main

import (
	"context"
	"errors"
	"os"
	"syscall"
	"time"

	"norain.local/norain/internal/nrp"
)

func init() { crossTest = guestExchange }

func guestExchange(plan manifest) (err error) {
	if len(plan.Binaries) != 1 || plan.Binaries[0].Name != "norain" || plan.CrossID == "" {
		return errors.New("unexpected cross manifest")
	}
	checkBinary(plan.Binaries[0], nil)
	if err := syscall.Mount("devtmpfs", "/dev", "devtmpfs", 0, ""); err != nil {
		return err
	}
	var serial *os.File
	for range 100 {
		serial, err = os.OpenFile("/dev/vport0p1", os.O_RDWR, 0)
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		return err
	}
	defer serial.Close()
	if _, err := nrp.Init("/lab"); err != nil {
		return err
	}
	const home = "/lab/C2"
	leaf, err := os.ReadFile(home + "/device.crt")
	if err != nil {
		return err
	}
	if err := nrp.Send(serial, nrp.Object{"cross_id": plan.CrossID, "device.crt": string(leaf)}); err != nil {
		return err
	}
	id, err := nrp.Receive(serial)
	if err != nil {
		return err
	}
	c2, err := bindIdentity(home, "C2", id)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	return exchangeFiles(ctx, c2, "C1", "/norain", serial, nrp.Object{})
}
