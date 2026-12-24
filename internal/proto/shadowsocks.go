package proto

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const ssMaxChunk = 0x3FFF // 16383 bytes per Shadowsocks AEAD spec

func ssMasterKey(password string, keyLen int) []byte {
	var b, prev []byte
	h := md5.New()
	for len(b) < keyLen {
		h.Reset()
		h.Write(prev)
		h.Write([]byte(password))
		prev = h.Sum(nil)
		b = append(b, prev...)
	}
	return b[:keyLen]
}

// hkdfSHA1 implements RFC 5869 HKDF-SHA1 for Shadowsocks AEAD subkey derivation using stdlib only.
func hkdfSHA1(secret, salt, info []byte, outLen int) []byte {
	prkMac := hmac.New(sha1.New, salt)
	prkMac.Write(secret)
	prk := prkMac.Sum(nil)

	var out, t []byte
	var counter byte = 1
	for len(out) < outLen {
		m := hmac.New(sha1.New, prk)
		m.Write(t)
		m.Write(info)
		m.Write([]byte{counter})
		t = m.Sum(nil)
		out = append(out, t...)
		counter++
	}
	return out[:outLen]
}

func ssNewAEAD(masterKey, salt []byte) (cipher.AEAD, error) {
	subkey := hkdfSHA1(masterKey, salt, []byte("ss-subkey"), len(masterKey))
	block, err := aes.NewCipher(subkey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func incNonce(b []byte) {
	for i := range b {
		b[i]++
		if b[i] != 0 {
			return
		}
	}
}

type ssConn struct {
	net.Conn
	masterKey []byte
	enc       cipher.AEAD
	dec       cipher.AEAD
	encNonce  [12]byte
	decNonce  [12]byte
	readBuf   []byte
	wmu       sync.Mutex
	rmu       sync.Mutex
}

func (c *ssConn) initWriter() error {
	if c.enc != nil {
		return nil
	}
	salt := make([]byte, len(c.masterKey))
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	aead, err := ssNewAEAD(c.masterKey, salt)
	if err != nil {
		return err
	}
	if _, err := c.Conn.Write(salt); err != nil {
		return err
	}
	c.enc = aead
	return nil
}

func (c *ssConn) initReader() error {
	if c.dec != nil {
		return nil
	}
	salt := make([]byte, len(c.masterKey))
	if _, err := io.ReadFull(c.Conn, salt); err != nil {
		return err
	}
	aead, err := ssNewAEAD(c.masterKey, salt)
	if err != nil {
		return err
	}
	c.dec = aead
	return nil
}

func (c *ssConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if err := c.initWriter(); err != nil {
		return 0, err
	}
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > ssMaxChunk {
			n = ssMaxChunk
		}
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(n))
		encLen := c.enc.Seal(nil, c.encNonce[:], lenBuf[:], nil)
		incNonce(c.encNonce[:])
		encPay := c.enc.Seal(nil, c.encNonce[:], p[:n], nil)
		incNonce(c.encNonce[:])
		if _, err := c.Conn.Write(append(encLen, encPay...)); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (c *ssConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if len(c.readBuf) > 0 {
		n := copy(p, c.readBuf)
		c.readBuf = c.readBuf[n:]
		return n, nil
	}
	if err := c.initReader(); err != nil {
		return 0, err
	}
	encLen := make([]byte, 2+c.dec.Overhead())
	if _, err := io.ReadFull(c.Conn, encLen); err != nil {
		return 0, err
	}
	lenBytes, err := c.dec.Open(nil, c.decNonce[:], encLen, nil)
	if err != nil {
		return 0, errors.New("SS_AUTH_FAILED")
	}
	incNonce(c.decNonce[:])
	payLen := int(binary.BigEndian.Uint16(lenBytes) & ssMaxChunk)
	encPay := make([]byte, payLen+c.dec.Overhead())
	if _, err := io.ReadFull(c.Conn, encPay); err != nil {
		return 0, err
	}
	plain, err := c.dec.Open(nil, c.decNonce[:], encPay, nil)
	if err != nil {
		return 0, errors.New("SS_AUTH_FAILED")
	}
	incNonce(c.decNonce[:])
	n := copy(p, plain)
	if n < len(plain) {
		c.readBuf = plain[n:]
	}
	return n, nil
}

// ServeShadowsocks runs a pure-Go Shadowsocks AEAD (aes-256-gcm only; rejects legacy stream ciphers).
func ServeShadowsocks(ctx context.Context, listen, method, password string, allow []string, ready func(string)) error {
	if strings.ToLower(method) != "aes-256-gcm" {
		return errors.New("UNSUPPORTED") // strictly AEAD only
	}
	if password == "" || len(allow) == 0 {
		return errors.New("INVALID_ARGUMENT")
	}
	allowSet := map[string]bool{}
	for _, a := range allow {
		norm, err := NormalizeHostPort(a)
		if err != nil {
			return err
		}
		allowSet[norm] = true
	}
	ln, err := net.Listen("tcp4", listen)
	if err != nil {
		return errors.New("LOCAL_CONFLICT")
	}
	defer ln.Close()
	if ready != nil {
		ready(ln.Addr().String())
	}
	key := ssMasterKey(password, 32)
	var wg sync.WaitGroup
	wg.Go(func() { <-ctx.Done(); ln.Close() })
	for {
		raw, err := ln.Accept()
		if err != nil {
			break
		}
		wg.Go(func() {
			defer raw.Close()
			_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
			c := &ssConn{Conn: raw, masterKey: key}
			var atyp [1]byte
			if _, err := io.ReadFull(c, atyp[:]); err != nil {
				return
			}
			host, port, err := readSOCKS5Addr(c, atyp[0])
			if err != nil {
				return
			}
			target := net.JoinHostPort(host, strconv.Itoa(port))
			norm, err := NormalizeHostPort(target)
			if err != nil || !allowSet[norm] {
				return
			}
			up, err := net.DialTimeout("tcp", target, 5*time.Second)
			if err != nil {
				return
			}
			defer up.Close()
			_ = raw.SetDeadline(time.Time{})
			var rwg sync.WaitGroup
			rwg.Go(func() { _, _ = io.Copy(up, c) })
			_, _ = io.Copy(c, up)
			rwg.Wait()
		})
	}
	wg.Wait()
	return nil
}

// DialShadowsocks dials a Shadowsocks AEAD (aes-256-gcm) endpoint.
func DialShadowsocks(ctx context.Context, endpoint, target, method, password string) (net.Conn, error) {
	if strings.ToLower(method) != "aes-256-gcm" {
		return nil, errors.New("UNSUPPORTED")
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", endpoint)
	if err != nil {
		return nil, errors.New("TARGET_UNAVAILABLE")
	}
	c := &ssConn{Conn: raw, masterKey: ssMasterKey(password, 32)}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		raw.Close()
		return nil, errors.New("INVALID_ARGUMENT")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		raw.Close()
		return nil, errors.New("INVALID_ARGUMENT")
	}
	var hdr []byte
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			hdr = append(hdr, 0x01)
			hdr = append(hdr, ip4...)
		} else {
			hdr = append(hdr, 0x04)
			hdr = append(hdr, ip.To16()...)
		}
	} else {
		hdr = append(hdr, 0x03, byte(len(host)))
		hdr = append(hdr, host...)
	}
	hdr = append(hdr, byte(port>>8), byte(port))
	if _, err := c.Write(hdr); err != nil {
		raw.Close()
		return nil, errors.New("CHANNEL_FAILED")
	}
	return c, nil
}

// ExportSSURI generates a SIP002 ss:// URI.
func ExportSSURI(method, password, host string, port int, tag string) string {
	userinfo := base64.RawURLEncoding.EncodeToString([]byte(method + ":" + password))
	u := fmt.Sprintf("ss://%s@%s:%d", userinfo, host, port)
	if tag != "" {
		u += "#" + url.PathEscape(tag)
	}
	return u
}
