package nrp

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestFraming(t *testing.T) {
	var b bytes.Buffer
	if err := Send(&b, Object{"version": 1}); err != nil {
		t.Fatal(err)
	}
	r, err := Receive(&b)
	if err != nil || r["version"] != float64(1) {
		t.Fatal(err)
	}
	for _, n := range []uint32{0, MaxControl + 1, 0xffffffff, 5} {
		b.Reset()
		binary.Write(&b, binary.BigEndian, n)
		if _, err := Receive(&b); err == nil {
			t.Fatal("accepted invalid frame")
		}
	}
	for _, s := range []string{"[]", "null", "{"} {
		b.Reset()
		Write(&b, []byte(s), MaxControl)
		if _, err := Receive(&b); err == nil {
			t.Fatal("accepted invalid JSON")
		}
	}
}

func TestAmbiguousControl(t *testing.T) {
	for _, s := range []string{
		`{"grant":false,"grant":true}`,
		`{"grant":false,"\u0067rant":true}`,
		`{"items":[{"a":1,"a":2}]}`,
		`{"a":"` + string([]byte{255}) + `"}`,
		`{"a":1}{}`,
		`{"a":` + string(bytes.Repeat([]byte("["), 34)) + "0" + string(bytes.Repeat([]byte("]"), 34)) + "}",
	} {
		var b bytes.Buffer
		if err := Write(&b, []byte(s), MaxControl); err != nil {
			t.Fatal(err)
		}
		if _, err := Receive(&b); err == nil {
			t.Fatal("ambiguous frame accepted")
		}
	}
}
