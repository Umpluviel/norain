package multitun

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"testing/iotest"
)

func TestPortFraming(t *testing.T) {
	var stream bytes.Buffer
	for _, n := range []int{0, 19, 1281, 65537} {
		if WritePacket(&stream, make([]byte, n)) == nil || stream.Len() != 0 {
			t.Fatalf("invalid frame size %d", n)
		}
	}
	for _, n := range []int{20, 1280, 89} {
		if err := WritePacket(&stream, bytes.Repeat([]byte{0xde}, n)); err != nil {
			t.Fatal(err)
		}
	}
	r := iotest.OneByteReader(&stream)
	for _, n := range []int{20, 1280, 89} {
		b, err := ReadPacket(r)
		if err != nil || !bytes.Equal(b, bytes.Repeat([]byte{0xde}, n)) {
			t.Fatalf("frame %d: %v", n, err)
		}
	}
	if _, err := ReadPacket(r); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{{0, 0}, {0, 19}, {5, 1}, {0, 20, 1, 2}} {
		if _, err := ReadPacket(bytes.NewReader(bad)); err == nil {
			t.Fatalf("bad frame %v", bad)
		}
	}
}
