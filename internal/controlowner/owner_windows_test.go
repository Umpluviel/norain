package controlowner

import (
	"encoding/binary"
	"testing"
)

func TestListenerInTable(t *testing.T) {
	table := make([]byte, 4+2*24)
	binary.LittleEndian.PutUint32(table, 2)
	for _, row := range [][]byte{table[4:28], table[28:]} {
		row[0] = 2
		copy(row[4:], []byte{127, 0, 0, 1})
		copy(row[8:], []byte{0x9e, 0xd4, 0xab, 0xcd})
		binary.LittleEndian.PutUint32(row[20:], 98765)
	}
	if listenerInTable(table, 0x9ed4) != 0 {
		t.Fatal("duplicate listener accepted")
	}
	table[4] = 5 // Established, not listening.
	if got := listenerInTable(table, 0x9ed4); got != 98765 {
		t.Fatalf("listener pid %d", got)
	}
	for _, n := range []int{0, 3, 4, 28, 51} {
		if listenerInTable(table[:n], 0x9ed4) != 0 {
			t.Fatal("truncated table accepted")
		}
	}
	table[4] = 2
	clear(table[8:12])
	if listenerInTable(table, 0x9ed4) != 0 {
		t.Fatal("wildcard conflict accepted")
	}
}
