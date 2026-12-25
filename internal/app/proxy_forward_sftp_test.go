package app

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"norain.local/norain/internal/proto"
	"norain.local/norain/internal/sshx"
)

// Exercise only an SFTP v3 subsystem handshake. No shell or exec is enabled.
// All keys and listeners are disposable and local to this test.
func TestForwardSFTPHandshake(t *testing.T) {
	for _, carrier := range []string{"tcp", "tls", "nlan", "http", "https", "socks5"} {
		t.Run(carrier, func(t *testing.T) {
			home := t.TempDir()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			const listen = "127.0.0.1:0"
			srv := sshx.ServerOptions{Listen: listen, Carrier: carrier, HomeDir: home, Username: "fixture", Password: "fixture-only"}
			cli := sshx.DialOptions{Carrier: carrier, Username: srv.Username, Password: srv.Password}
			if carrier == "nlan" {
				srv.CarrierPSK = "local-fixture-only"
				cli.CarrierPSK = srv.CarrierPSK
			}
			if carrier == "tls" || carrier == "https" {
				cert, key, e := proto.GenerateTLS([]string{"127.0.0.1"}, time.Hour)
				if e != nil {
					t.Fatal(e)
				}
				cli.CAFile = filepath.Join(home, "fixture.crt")
				keyFile := filepath.Join(home, "fixture.key")
				if e = os.WriteFile(cli.CAFile, cert, 0600); e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(keyFile, key, 0600); e != nil {
					t.Fatal(e)
				}
				srv.TLSConfig, e = proto.LoadServerTLS(cli.CAFile, keyFile)
				if e != nil {
					t.Fatal(e)
				}
			}
			viaProxy := carrier == "http" || carrier == "https" || carrier == "socks5"
			if viaProxy {
				srv.Carrier = "tcp"
			}
			started := make(chan [2]string, 1)
			finished := make(chan error, 2)
			go func() { finished <- sshx.Serve(ctx, srv, func(addr, fp string) { started <- [2]string{addr, fp} }) }()
			select {
			case pair := <-started:
				cli.Endpoint, cli.HostKeyFP = pair[0], pair[1]
			case e := <-finished:
				t.Fatalf("SSH start: %v", e)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			var proxy *proto.Server
			if viaProxy {
				var e error
				proxy, e = proto.NewServer(proto.Options{Protocol: carrier, Listen: listen, Allow: []string{cli.Endpoint}, TLSConfig: srv.TLSConfig})
				if e != nil {
					t.Fatal(e)
				}
				ready := make(chan string, 1)
				go func() { finished <- proxy.Serve(ctx, func(addr string) { ready <- addr }) }()
				select {
				case cli.ProxyEndpoint = <-ready:
				case e := <-finished:
					t.Fatalf("proxy start: %v", e)
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			client, e := sshx.Dial(ctx, cli)
			if e != nil {
				t.Fatal(e)
			}
			defer client.Close()
			interrupt := context.AfterFunc(ctx, func() { _ = client.Close() })
			defer interrupt()
			session, e := client.NewSession()
			if e != nil {
				t.Fatal(e)
			}
			defer session.Close()
			in, e := session.StdinPipe()
			if e != nil {
				t.Fatal(e)
			}
			out, e := session.StdoutPipe()
			if e != nil {
				t.Fatal(e)
			}
			if e = session.RequestSubsystem("sftp"); e != nil {
				t.Fatal(e)
			}
			// SSH_FXP_INIT, version 3. Expect SSH_FXP_VERSION 3 without extensions.
			if _, e = in.Write([]byte{0, 0, 0, 5, 1, 0, 0, 0, 3}); e != nil {
				t.Fatal(e)
			}
			var reply [9]byte
			if _, e = io.ReadFull(out, reply[:]); e != nil || reply != [9]byte{0, 0, 0, 5, 2, 0, 0, 0, 3} {
				t.Fatalf("SFTP reply %v: %v", reply, e)
			}
			_ = session.Close()
			_ = client.Close()
			cancel()
			children := 1
			if viaProxy {
				children++
			}
			for range children {
				select {
				case e := <-finished:
					if e != nil {
						t.Fatal(e)
					}
				case <-time.After(4 * time.Second):
					t.Fatal("listener shutdown timeout")
				}
			}
			if viaProxy {
				st := proxy.Stats()
				if st.Total != 1 || st.Active != 0 || st.BytesTX == 0 || st.BytesRX == 0 {
					t.Fatalf("unexpected proxy stats: %+v", st)
				}
			}
		})
	}
}
