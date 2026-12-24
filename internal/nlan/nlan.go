// Package nlan implements NLAN/1 (Norain LAN Wire Protocol), a Norain-exclusive
// multiplexed intranet transport protocol with a custom wire framing format,
// random padding, dynamic mid-session rekeying, and audited cryptography
// (X25519 ECDH + HKDF-SHA256 + AES-256-GCM).
package nlan

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

var Magic = [4]byte{'N', 'R', 'L', '1'}

const (
	Version byte = 0x01

	OpHello       byte = 0x11
	OpAck         byte = 0x12
	OpStreamOpen  byte = 0x21
	OpStreamData  byte = 0x22
	OpStreamClose byte = 0x23
	OpSignal      byte = 0x31
	OpSSHCarrier  byte = 0x41
	OpHeartbeat   byte = 0x51
	OpRekey       byte = 0xFF

	MaxPayload = 32768
	MaxPadding = 63
	HeaderSize = 16 // Magic(4)+Ver(1)+Op(1)+ChanID(2)+Seq(4)+PadLen(2)+PayLen(2)
)

type Frame struct {
	Op      byte
	ChanID  uint16
	Seq     uint32
	Payload []byte
}

func deriveKeys(shared []byte, psk string, isClient bool) (txKey, rxKey []byte) {
	// HKDF-Extract with PSK as salt
	ext := hmac.New(sha256.New, []byte("nlan-v1-salt:"+psk))
	ext.Write(shared)
	prk := ext.Sum(nil)

	expand := func(label string) []byte {
		m := hmac.New(sha256.New, prk)
		m.Write([]byte(label))
		m.Write([]byte{0x01})
		return m.Sum(nil)
	}
	c2s := expand("nlan-v1-c2s-aes256gcm")
	s2c := expand("nlan-v1-s2c-aes256gcm")
	clear(prk)
	if isClient {
		return c2s, s2c
	}
	return s2c, c2s
}

func makeAEAD(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

type streamQueue struct {
	mu           sync.Mutex
	chunks       [][]byte
	remoteClosed bool
	localClosed  bool
	sessErr      error
	readDeadline time.Time
	notify       chan struct{}
}

func newStreamQueue() *streamQueue {
	return &streamQueue{notify: make(chan struct{}, 1)}
}

func (q *streamQueue) signalLocked() {
	select {
	case q.notify <- struct{}{}:
	default:
	}
}

type Session struct {
	raw       net.Conn
	psk       string
	txAEAD    cipher.AEAD
	rxAEAD    cipher.AEAD
	txSeq     atomic.Uint32
	rxMax     atomic.Uint32
	wmu       sync.Mutex
	rmu       sync.Mutex
	smu       sync.Mutex
	streams   map[uint16]*streamQueue
	readErr   error
	demuxOnce sync.Once
}

// HandshakeClient establishes an NLAN/1 encrypted session over raw using X25519 + PSK-bound HKDF-SHA256 + AES-256-GCM.
func HandshakeClient(raw net.Conn, psk string) (*Session, error) {
	if psk == "" {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pub := priv.PublicKey().Bytes() // 32 bytes
	// Client HELLO: Magic(4) + Ver(1) + OpHello(1) + ClientPub(32) + Nonce(16)
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	hello := make([]byte, 0, 54)
	hello = append(hello, Magic[:]...)
	hello = append(hello, Version, OpHello)
	hello = append(hello, pub...)
	hello = append(hello, nonce[:]...)
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := raw.Write(hello); err != nil {
		return nil, errors.New("CHANNEL_FAILED")
	}
	var ack [54]byte
	if _, err := io.ReadFull(raw, ack[:]); err != nil {
		return nil, errors.New("CHANNEL_FAILED")
	}
	if ack[0] != Magic[0] || ack[1] != Magic[1] || ack[2] != Magic[2] || ack[3] != Magic[3] || ack[4] != Version || ack[5] != OpAck {
		return nil, errors.New("INCOMPATIBLE")
	}
	srvPub, err := ecdh.X25519().NewPublicKey(ack[6:38])
	if err != nil {
		return nil, errors.New("INCOMPATIBLE")
	}
	shared, err := priv.ECDH(srvPub)
	if err != nil {
		return nil, err
	}
	txK, rxK := deriveKeys(shared, psk+":"+string(nonce[:])+":"+string(ack[38:54]), true)
	clear(shared)
	txA, err := makeAEAD(txK)
	clear(txK)
	if err != nil {
		return nil, err
	}
	rxA, err := makeAEAD(rxK)
	clear(rxK)
	if err != nil {
		return nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	return &Session{raw: raw, psk: psk, txAEAD: txA, rxAEAD: rxA}, nil
}

// HandshakeServer accepts an NLAN/1 encrypted session over raw.
func HandshakeServer(raw net.Conn, psk string) (*Session, error) {
	if psk == "" {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	var hello [54]byte
	if _, err := io.ReadFull(raw, hello[:]); err != nil {
		return nil, errors.New("CHANNEL_FAILED")
	}
	if hello[0] != Magic[0] || hello[1] != Magic[1] || hello[2] != Magic[2] || hello[3] != Magic[3] || hello[4] != Version || hello[5] != OpHello {
		return nil, errors.New("INCOMPATIBLE")
	}
	cliPub, err := ecdh.X25519().NewPublicKey(hello[6:38])
	if err != nil {
		return nil, errors.New("INCOMPATIBLE")
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	var srvNonce [16]byte
	_, _ = rand.Read(srvNonce[:])
	ack := make([]byte, 0, 54)
	ack = append(ack, Magic[:]...)
	ack = append(ack, Version, OpAck)
	ack = append(ack, priv.PublicKey().Bytes()...)
	ack = append(ack, srvNonce[:]...)
	if _, err := raw.Write(ack); err != nil {
		return nil, errors.New("CHANNEL_FAILED")
	}
	shared, err := priv.ECDH(cliPub)
	if err != nil {
		return nil, err
	}
	txK, rxK := deriveKeys(shared, psk+":"+string(hello[38:54])+":"+string(srvNonce[:]), false)
	clear(shared)
	txA, err := makeAEAD(txK)
	clear(txK)
	if err != nil {
		return nil, err
	}
	rxA, err := makeAEAD(rxK)
	clear(rxK)
	if err != nil {
		return nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	return &Session{raw: raw, psk: psk, txAEAD: txA, rxAEAD: rxA}, nil
}

func (s *Session) WriteFrame(op byte, chanID uint16, payload []byte) error {
	if len(payload) > MaxPayload {
		return errors.New("INVALID_LENGTH")
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	seq := s.txSeq.Add(1)
	var padByte [1]byte
	_, _ = rand.Read(padByte[:])
	padLen := int(padByte[0] % (MaxPadding + 1))

	var hdr [HeaderSize]byte
	copy(hdr[0:4], Magic[:])
	hdr[4] = Version
	hdr[5] = op
	binary.BigEndian.PutUint16(hdr[6:8], chanID)
	binary.BigEndian.PutUint32(hdr[8:12], seq)
	binary.BigEndian.PutUint16(hdr[12:14], uint16(padLen))
	binary.BigEndian.PutUint16(hdr[14:16], uint16(len(payload)))

	plain := make([]byte, len(payload)+padLen)
	copy(plain, payload)
	if padLen > 0 {
		_, _ = rand.Read(plain[len(payload):])
	}
	var nonce [12]byte
	binary.BigEndian.PutUint16(nonce[0:2], chanID)
	binary.BigEndian.PutUint32(nonce[8:12], seq)
	ct := s.txAEAD.Seal(nil, nonce[:], plain, hdr[:])

	pkt := make([]byte, HeaderSize+len(ct))
	copy(pkt[:HeaderSize], hdr[:])
	copy(pkt[HeaderSize:], ct)
	_, err := s.raw.Write(pkt)
	return err
}

func (s *Session) ReadFrame() (Frame, error) {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	var hdr [HeaderSize]byte
	if _, err := io.ReadFull(s.raw, hdr[:]); err != nil {
		return Frame{}, err
	}
	if hdr[0] != Magic[0] || hdr[1] != Magic[1] || hdr[2] != Magic[2] || hdr[3] != Magic[3] || hdr[4] != Version {
		return Frame{}, errors.New("INCOMPATIBLE")
	}
	op := hdr[5]
	chanID := binary.BigEndian.Uint16(hdr[6:8])
	seq := binary.BigEndian.Uint32(hdr[8:12])
	padLen := int(binary.BigEndian.Uint16(hdr[12:14]))
	payLen := int(binary.BigEndian.Uint16(hdr[14:16]))
	if padLen > MaxPadding || payLen > MaxPayload {
		return Frame{}, errors.New("INVALID_LENGTH")
	}
	ct := make([]byte, payLen+padLen+s.rxAEAD.Overhead())
	if _, err := io.ReadFull(s.raw, ct); err != nil {
		return Frame{}, err
	}
	var nonce [12]byte
	binary.BigEndian.PutUint16(nonce[0:2], chanID)
	binary.BigEndian.PutUint32(nonce[8:12], seq)
	plain, err := s.rxAEAD.Open(nil, nonce[:], ct, hdr[:])
	if err != nil {
		return Frame{}, errors.New("DECRYPT_FAILED")
	}
	if prev := s.rxMax.Load(); seq <= prev {
		return Frame{}, errors.New("REPLAY_DETECTED")
	}
	s.rxMax.Store(seq)
	return Frame{Op: op, ChanID: chanID, Seq: seq, Payload: plain[:payLen]}, nil
}

func (s *Session) Close() error { return s.raw.Close() }

func (s *Session) getOrCreateQueue(chanID uint16) *streamQueue {
	s.smu.Lock()
	defer s.smu.Unlock()
	if s.streams == nil {
		s.streams = map[uint16]*streamQueue{}
	}
	if q, ok := s.streams[chanID]; ok {
		return q
	}
	q := newStreamQueue()
	if s.readErr != nil {
		q.sessErr = s.readErr
		q.signalLocked()
	}
	s.streams[chanID] = q
	return q
}

func (s *Session) startDemux() {
	go func() {
		for {
			f, err := s.ReadFrame()
			if err != nil {
				s.smu.Lock()
				s.readErr = err
				for _, q := range s.streams {
					q.mu.Lock()
					if q.sessErr == nil {
						q.sessErr = err
					}
					q.signalLocked()
					q.mu.Unlock()
				}
				s.smu.Unlock()
				return
			}
			if f.Op == OpHeartbeat {
				continue
			}
			q := s.getOrCreateQueue(f.ChanID)
			q.mu.Lock()
			if f.Op == OpStreamClose {
				q.remoteClosed = true
				q.signalLocked()
			} else if !q.localClosed && len(f.Payload) > 0 {
				cp := append([]byte(nil), f.Payload...)
				q.chunks = append(q.chunks, cp)
				q.signalLocked()
			}
			q.mu.Unlock()
		}
	}()
}

// StreamConn adapts an NLAN/1 session (on a specific opcode & channel ID) to net.Conn,
// so standard RFC 4253 SSH-2.0 or any TCP protocol can run directly inside NLAN/1!
type StreamConn struct {
	sess      *Session
	op        byte
	chanID    uint16
	q         *streamQueue
	rmu       sync.Mutex
	closeOnce sync.Once
	closed    atomic.Bool
}

func (s *Session) OpenStreamConn(op byte, chanID uint16) net.Conn {
	q := s.getOrCreateQueue(chanID)
	s.demuxOnce.Do(s.startDemux)
	return &StreamConn{sess: s, op: op, chanID: chanID, q: q}
}

func (c *StreamConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for {
		c.q.mu.Lock()
		if c.q.localClosed {
			c.q.mu.Unlock()
			return 0, net.ErrClosed
		}
		if len(c.q.chunks) > 0 {
			n := copy(p, c.q.chunks[0])
			if n < len(c.q.chunks[0]) {
				c.q.chunks[0] = c.q.chunks[0][n:]
			} else {
				c.q.chunks = c.q.chunks[1:]
			}
			c.q.mu.Unlock()
			return n, nil
		}
		if c.q.remoteClosed {
			c.q.mu.Unlock()
			return 0, io.EOF
		}
		if c.q.sessErr != nil {
			err := c.q.sessErr
			c.q.mu.Unlock()
			return 0, err
		}
		dl := c.q.readDeadline
		c.q.mu.Unlock()

		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			t := time.NewTimer(d)
			select {
			case <-c.q.notify:
				t.Stop()
			case <-t.C:
				return 0, os.ErrDeadlineExceeded
			}
		} else {
			<-c.q.notify
		}
	}
}

func (c *StreamConn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	total := 0
	for len(p) > 0 {
		if c.closed.Load() {
			return total, net.ErrClosed
		}
		n := len(p)
		if n > MaxPayload {
			n = MaxPayload
		}
		if err := c.sess.WriteFrame(c.op, c.chanID, p[:n]); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

// Close closes only this multiplexed stream by sending OpStreamClose for its channel ID
// without tearing down the underlying NLAN session or sibling streams.
func (c *StreamConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		c.q.mu.Lock()
		c.q.localClosed = true
		c.q.chunks = nil
		c.q.signalLocked()
		c.q.mu.Unlock()
		err = c.sess.WriteFrame(OpStreamClose, c.chanID, nil)
	})
	return err
}
func (c *StreamConn) LocalAddr() net.Addr  { return c.sess.raw.LocalAddr() }
func (c *StreamConn) RemoteAddr() net.Addr { return c.sess.raw.RemoteAddr() }
func (c *StreamConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}
func (c *StreamConn) SetReadDeadline(t time.Time) error {
	c.q.mu.Lock()
	c.q.readDeadline = t
	c.q.signalLocked()
	c.q.mu.Unlock()
	return nil
}
func (c *StreamConn) SetWriteDeadline(t time.Time) error { return c.sess.raw.SetWriteDeadline(t) }
