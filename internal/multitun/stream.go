// Package multitun maps several authenticated userspace nodes onto one
// local IPv4 adapter. Wire addresses and signed rosters stay unchanged.
package multitun

import (
	"encoding/binary"
	"errors"
	"io"
)

const maxIP = 1280

var errPacket = errors.New("无效的共享网卡数据包长度")

func WritePacket(w io.Writer, packet []byte) error {
	if len(packet) < 20 || len(packet) > maxIP {
		return errPacket
	}
	b := make([]byte, 2+len(packet))
	binary.BigEndian.PutUint16(b, uint16(len(packet)))
	copy(b[2:], packet)
	n, err := w.Write(b)
	if err == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return err
}

func ReadPacket(r io.Reader) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint16(header[:])
	if n < 20 || n > maxIP {
		return nil, errPacket
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}
