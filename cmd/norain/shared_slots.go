package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"norain.local/norain/internal/identity"
)

const slotsFile = "shared-adapter-slots.json"

type slotRecord struct {
	Device string `json:"device_id"`
	Slot   byte   `json:"slot"`
}

// Device identities survive renames, owner transfers, and archival. A
// replacement profile with the same display name must not inherit a binding.
type slotBook map[string]byte

func (d profile) readSlots() (slotBook, error) {
	book := slotBook{}
	path := d.path(slotsFile)
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return book, nil
	}
	bad := errors.New("请核对 " + slotsFile + "，网段编号记录损坏或无法读取")
	if err != nil || !info.Mode().IsRegular() || info.Size() > 64<<10 {
		return nil, bad
	}
	records, err := identity.Read[[]slotRecord](path)
	if err != nil || records == nil || len(records) > 254 {
		return nil, bad
	}
	var used [256]bool
	for _, r := range records {
		id, e := hex.DecodeString(r.Device)
		if e != nil || len(id) != 32 || r.Device != strings.ToLower(r.Device) || r.Slot == 0 || r.Slot == 255 || book[r.Device] != 0 || used[r.Slot] {
			return nil, bad
		}
		book[r.Device] = r.Slot
		used[r.Slot] = true
	}
	return book, nil
}

func (d profile) suggestSlots(rows []networkRow) {
	slots, err := d.readSlots()
	var used [256]bool
	for _, n := range slots {
		used[n] = true
	}
	next := 1
	for i := range rows {
		row := &rows[i]
		if row.State != "owner" && row.State != "member" {
			continue
		}
		if err != nil {
			row.SlotError = err.Error()
			continue
		}
		if n := slots[row.DeviceID]; n != 0 {
			row.Slot = n
			continue
		}
		// Consider offline profiles too. Listing does not reserve a slot.
		for next <= 254 && used[next] {
			next++
		}
		if next > 254 {
			row.SlotError = "共享网卡网段编号已用完，请先释放不再使用的网段"
			continue
		}
		row.Slot = byte(next)
		next++
	}
}

func (d profile) plannedSlots(plan []sharedMapping) (slotBook, error) {
	book, err := d.readSlots()
	if err != nil {
		return nil, err
	}
	for _, m := range plan {
		delete(book, m.deviceID)
	}
	var used [256]bool
	for _, n := range book {
		used[n] = true
	}
	for _, m := range plan {
		n := m.local.As4()[2]
		if used[n] {
			return nil, fmt.Errorf("网段 %d 已由其他网络保留，请更换编号或同时调整该网络（包括离线或已归档网络）", n)
		}
		if book[m.deviceID] != 0 {
			return nil, errors.New("所选网络使用了同一设备身份，请核对配置")
		}
		book[m.deviceID] = n
		used[n] = true
	}
	return book, nil
}

// Write only while holding the catalog lock. Keep the last confirmed
// choices when opening the device or attaching any of its ports fails.
func (d profile) writeSlots(book slotBook) error {
	records := make([]slotRecord, 0, len(book))
	for _, id := range slices.Sorted(maps.Keys(book)) {
		records = append(records, slotRecord{id, book[id]})
	}
	if err := identity.Write(d.path(slotsFile), records); err != nil {
		return err
	}
	return syncPoint(string(d))
}

func (d profile) saveSharedSlots(plan []sharedMapping) error {
	return d.locked(func() error {
		book, err := d.plannedSlots(plan)
		if err != nil {
			return err
		}
		for _, m := range plan {
			row := m.dir.describeNetwork(m.name)
			if row.Error != "" || row.DeviceID != m.deviceID || row.IP != m.original.String() {
				return fmt.Errorf("%s 身份或地址发生变化，请重新选择", m.name)
			}
		}
		return d.writeSlots(book)
	})
}

func (d profile) releaseSharedSlot(id string) error {
	book, err := d.readSlots()
	if err != nil || book[id] == 0 {
		return err
	}
	delete(book, id)
	return d.writeSlots(book)
}
