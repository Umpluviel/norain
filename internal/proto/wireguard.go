package proto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"
)

// WGKeypair holds a standard X25519 WireGuard keypair (Base64 encoded, 32 bytes each).
type WGKeypair struct {
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
}

// GenerateWGKeypair creates a Curve25519 keypair using Go stdlib crypto/ecdh (no external wg tool needed).
func GenerateWGKeypair() (WGKeypair, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return WGKeypair{}, err
	}
	return WGKeypair{
		PrivateKey: base64.StdEncoding.EncodeToString(priv.Bytes()),
		PublicKey:  base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
	}, nil
}

// WGTunnel provides an in-project pure-Go X25519 + AES-256-GCM encrypted UDP tunnel.
type WGTunnel struct {
	aead    cipher.AEAD
	txSeq   atomic.Uint64
	mu      sync.Mutex
	maxSeen uint64
}

func NewWGTunnel(localPrivB64, peerPubB64 string) (*WGTunnel, error) {
	privBytes, err := base64.StdEncoding.DecodeString(localPrivB64)
	if err != nil {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	pubBytes, err := base64.StdEncoding.DecodeString(peerPubB64)
	if err != nil {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	priv, err := ecdh.X25519().NewPrivateKey(privBytes)
	if err != nil {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	pub, err := ecdh.X25519().NewPublicKey(pubBytes)
	if err != nil {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	shared, err := priv.ECDH(pub)
	if err != nil {
		return nil, err
	}
	key := sha256.Sum256(shared)
	clear(shared)
	blk, err := aes.NewCipher(key[:])
	clear(key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	return &WGTunnel{aead: aead}, nil
}

func (t *WGTunnel) SealPacket(plaintext []byte) []byte {
	seq := t.txSeq.Add(1)
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:], seq)
	out := make([]byte, 8, 8+len(plaintext)+t.aead.Overhead())
	binary.LittleEndian.PutUint64(out[:8], seq)
	return t.aead.Seal(out, nonce[:], plaintext, out[:8])
}

func (t *WGTunnel) OpenPacket(pkt []byte) ([]byte, error) {
	if len(pkt) < 8+t.aead.Overhead() {
		return nil, errors.New("INVALID_FRAME")
	}
	seq := binary.LittleEndian.Uint64(pkt[:8])
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:], seq)
	plain, err := t.aead.Open(nil, nonce[:], pkt[8:], pkt[:8])
	if err != nil {
		return nil, errors.New("DECRYPT_FAILED")
	}
	t.mu.Lock()
	if seq <= t.maxSeen {
		t.mu.Unlock()
		return nil, errors.New("REPLAY_DETECTED")
	}
	t.maxSeen = seq
	t.mu.Unlock()
	return plain, nil
}

// ServeWGTunnelUDP binds a local UDP socket carrying X25519+AES-256-GCM encrypted payloads.
func (t *WGTunnel) BindUDP(listen string) (*net.UDPConn, error) {
	addr, err := net.ResolveUDPAddr("udp4", listen)
	if err != nil {
		return nil, err
	}
	return net.ListenUDP("udp4", addr)
}
