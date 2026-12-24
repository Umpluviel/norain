package proto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync/atomic"
)

// ESPCodec provides an in-project pure-Go IPsec ESP-style AEAD (AES-256-GCM + SPI + Sequence)
// packet encapsulator/decapsulator with zero external daemon dependencies.
type ESPCodec struct {
	SPI  uint32
	aead cipher.AEAD
	seq  atomic.Uint32
}

func NewESPCodec(spi uint32, psk string) (*ESPCodec, error) {
	if psk == "" {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	key := sha256.Sum256([]byte("norain-esp:" + psk))
	blk, err := aes.NewCipher(key[:])
	clear(key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	return &ESPCodec{SPI: spi, aead: aead}, nil
}

func (e *ESPCodec) Encapsulate(payload []byte) []byte {
	seq := e.seq.Add(1)
	var aad [8]byte
	binary.BigEndian.PutUint32(aad[0:4], e.SPI)
	binary.BigEndian.PutUint32(aad[4:8], seq)
	var nonce [12]byte
	copy(nonce[4:12], aad[:])
	out := append([]byte(nil), aad[:]...)
	return e.aead.Seal(out, nonce[:], payload, aad[:])
}

func (e *ESPCodec) Decapsulate(pkt []byte) ([]byte, error) {
	if len(pkt) < 8+e.aead.Overhead() {
		return nil, errors.New("INVALID_FRAME")
	}
	if binary.BigEndian.Uint32(pkt[0:4]) != e.SPI {
		return nil, errors.New("IDENTITY_MISMATCH")
	}
	var nonce [12]byte
	copy(nonce[4:12], pkt[0:8])
	plain, err := e.aead.Open(nil, nonce[:], pkt[8:], pkt[0:8])
	if err != nil {
		return nil, errors.New("DECRYPT_FAILED")
	}
	return plain, nil
}

// ExportSSHConfig generates a standalone OpenSSH/SFTP client config pinned to a local Norain tunnel port.
func ExportSSHConfig(alias, user string, localPort int) string {
	if user == "" {
		user = "norain"
	}
	return fmt.Sprintf(`Host %s
    HostName 127.0.0.1
    Port %d
    User %s
    StrictHostKeyChecking yes
    IdentitiesOnly yes
`, alias, localPort, user)
}
