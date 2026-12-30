package multitun

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

// Port pins an OS subnet to one authenticated core. Reopen is only for
// transient roster rebuilds in that same process, never a replacement node.
type Port struct {
	Local   netip.Addr
	Conn    net.Conn
	Reopen  func(context.Context) (net.Conn, error)
	Changed func(bool)
}

type link struct {
	Port
	active atomic.Pointer[session]
}
type session struct{ send chan []byte }
type delivery struct {
	link   *link
	source *session
	packet []byte
}

// Run owns the adapter and the initial connections. A stalled core can
// overflow its own bounded queue but cannot block any other network.
func Run(ctx context.Context, nic tun.Device, ports []Port) (err error) {
	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() {
		cancel()
		err = errors.Join(err, nic.Close())
		workers.Wait()
	}()
	var routes [256]*link
	incoming := make(chan delivery, 256)
	ended := make(chan struct{}, len(ports))
	failed := make(chan error, 2)
	for _, p := range ports {
		l := &link{Port: p}
		routes[p.Local.As4()[2]] = l
		l.active.Store(&session{send: make(chan []byte, 128)})
		workers.Go(func() {
			l.serve(ctx, incoming)
			ended <- struct{}{}
		})
	}
	workers.Go(func() { failed <- readHost(ctx, nic, routes) })
	workers.Go(func() { failed <- writeHost(ctx, nic, incoming) })
	for remaining := len(ports); remaining > 0; {
		select {
		case <-ctx.Done():
			return nil
		case <-ended:
			remaining--
		case err := <-failed:
			return err
		}
	}
	return nil
}

const padding = 16

func readHost(ctx context.Context, nic tun.Device, routes [256]*link) error {
	batch := make([][]byte, nic.BatchSize())
	sizes := make([]int, len(batch))
	for i := range batch {
		batch[i] = make([]byte, padding+65535)
	}
	for ctx.Err() == nil {
		n, err := nic.Read(batch, sizes, padding)
		if err != nil {
			return fmt.Errorf("共享网卡读取失败: %w", err)
		}
		for i := 0; i < n; i++ {
			if sizes[i] < 20 || sizes[i] > maxIP {
				continue
			}
			b := batch[i][padding : padding+sizes[i]]
			l := routes[b[18]]
			if l == nil {
				continue
			}
			s := l.active.Load()
			if s == nil || !Translate(b, l.Local, true) {
				continue
			}
			select {
			case s.send <- append([]byte(nil), b...):
			default:
			}
		}
	}
	return nil
}

func writeHost(ctx context.Context, nic tun.Device, incoming <-chan delivery) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case item := <-incoming:
			// A roster reload can retire a session while the NIC is busy.
			if item.link.active.Load() != item.source {
				continue
			}
			b := item.packet
			buf := make([]byte, padding+len(b))
			copy(buf[padding:], b)
			if _, err := nic.Write([][]byte{buf}, padding); err != nil {
				return fmt.Errorf("共享网卡写入失败: %w", err)
			}
		}
	}
}

func (l *link) serve(ctx context.Context, incoming chan<- delivery) {
	conn := l.Conn
	for {
		if l.Changed != nil {
			l.Changed(true)
		}
		l.forward(ctx, conn, incoming)
		l.active.Store(nil)
		if l.Changed != nil {
			l.Changed(false)
		}
		if l.Reopen == nil || ctx.Err() != nil {
			return
		}
		var err error
		conn, err = l.Reopen(ctx)
		if err != nil {
			return
		}
		// Never replay queued packets after a roster change.
		l.active.Store(&session{send: make(chan []byte, 128)})
	}
}

func (l *link) forward(ctx context.Context, c net.Conn, incoming chan<- delivery) {
	ctx, cancel := context.WithCancel(ctx)
	writerDone := make(chan struct{})
	s := l.active.Load()
	go func() {
		defer close(writerDone)
		defer c.Close()
		for {
			select {
			case <-ctx.Done():
				return
			case b := <-s.send:
				c.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if WritePacket(c, b) != nil {
					return
				}
			}
		}
	}()
	for ctx.Err() == nil {
		packet, err := ReadPacket(c)
		if err != nil {
			break
		}
		if !Translate(packet, l.Local, false) {
			continue
		}
		select {
		case incoming <- delivery{l, s, packet}:
		case <-ctx.Done():
		}
	}
	cancel()
	c.Close()
	<-writerDone
}
