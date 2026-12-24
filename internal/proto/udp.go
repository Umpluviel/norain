package proto

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// UDPForwarder relays UDP datagrams from a local listener to a fixed allowed target.
type UDPForwarder struct {
	Listen  string
	Target  string
	BytesTX atomic.Uint64
	BytesRX atomic.Uint64
}

func (f *UDPForwarder) Serve(ctx context.Context, ready func(string)) error {
	if _, err := NormalizeHostPort(f.Target); err != nil {
		return err
	}
	laddr, err := net.ResolveUDPAddr("udp4", f.Listen)
	if err != nil {
		return errors.New("INVALID_ARGUMENT")
	}
	raddr, err := net.ResolveUDPAddr("udp4", f.Target)
	if err != nil {
		return errors.New("INVALID_ARGUMENT")
	}
	conn, err := net.ListenUDP("udp4", laddr)
	if err != nil {
		return errors.New("LOCAL_CONFLICT")
	}
	defer conn.Close()
	if ready != nil {
		ready(conn.LocalAddr().String())
	}

	var mu sync.Mutex
	sessions := map[string]*net.UDPConn{}
	var wg sync.WaitGroup
	wg.Go(func() {
		<-ctx.Done()
		conn.Close()
		mu.Lock()
		for _, u := range sessions {
			u.Close()
		}
		mu.Unlock()
	})

	buf := make([]byte, 65535)
	for {
		n, clientAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		key := clientAddr.String()
		mu.Lock()
		up, ok := sessions[key]
		if !ok {
			up, err = net.DialUDP("udp4", nil, raddr)
			if err != nil {
				mu.Unlock()
				continue
			}
			sessions[key] = up
			cAddr := clientAddr
			uCopy := up
			wg.Go(func() {
				defer func() {
					mu.Lock()
					delete(sessions, key)
					mu.Unlock()
					uCopy.Close()
				}()
				rb := make([]byte, 65535)
				for {
					_ = uCopy.SetReadDeadline(time.Now().Add(60 * time.Second))
					rn, err := uCopy.Read(rb)
					if err != nil {
						return
					}
					if wn, err := conn.WriteToUDP(rb[:rn], cAddr); err == nil {
						f.BytesRX.Add(uint64(wn))
					}
				}
			})
		}
		mu.Unlock()
		if wn, err := up.Write(buf[:n]); err == nil {
			f.BytesTX.Add(uint64(wn))
		}
	}
	wg.Wait()
	return nil
}
