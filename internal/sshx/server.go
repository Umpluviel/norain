package sshx

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
	"norain.local/norain/internal/nlan"
	"norain.local/norain/internal/proto"
	"norain.local/norain/internal/version"
)

type ServerOptions struct {
	Listen       string // e.g. 127.0.0.1:2222 or 0.0.0.0:2222
	Carrier      string // "tcp" (standard SSH-2.0), "tls" (SSH-over-TLS1.3), "nlan" (SSH-over-NLAN/1)
	CarrierPSK   string // required when Carrier == "nlan"
	TLSConfig    *tls.Config
	HomeDir      string // stores ssh_host_ed25519 and roots SFTP in <HomeDir>/files
	Username     string
	Password     string
	AuthorizedPK string   // optional authorized_keys public key line
	AllowForward []string // allowed direct-tcpip targets (host:port)
	EnableExec   bool     // explicit opt-in for remote command execution
}

// LoadOrCreateHostKey loads or generates a persistent Ed25519 SSH host key.
func LoadOrCreateHostKey(homeDir string) (ssh.Signer, string, error) {
	if err := os.MkdirAll(homeDir, 0700); err != nil {
		return nil, "", err
	}
	keyPath := filepath.Join(homeDir, "ssh_host_ed25519")
	b, err := os.ReadFile(keyPath)
	if os.IsNotExist(err) {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, "", err
		}
		der, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return nil, "", err
		}
		b = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		clear(der)
		if err := os.WriteFile(keyPath, b, 0600); err != nil {
			return nil, "", err
		}
	} else if err != nil {
		return nil, "", err
	}
	signer, err := ssh.ParsePrivateKey(b)
	if err != nil {
		return nil, "", err
	}
	return signer, ssh.FingerprintSHA256(signer.PublicKey()), nil
}

// Serve runs Norain's built-in RFC 4253 SSH-2.0 + SFTP v3 server over TCP, TLS 1.3, or NLAN/1.
func Serve(ctx context.Context, opt ServerOptions, ready func(addr, hostFP string)) error {
	carrier := strings.ToLower(strings.TrimSpace(opt.Carrier))
	if carrier == "" {
		carrier = "tcp"
	}
	if opt.Listen == "" {
		opt.Listen = "127.0.0.1:0"
	}
	if opt.HomeDir == "" {
		return errors.New("INVALID_ARGUMENT")
	}
	if opt.Username == "" || (opt.Password == "" && opt.AuthorizedPK == "") {
		return errors.New("INVALID_ARGUMENT")
	}
	if carrier == "nlan" && opt.CarrierPSK == "" {
		return errors.New("INVALID_ARGUMENT")
	}
	if carrier == "tls" && opt.TLSConfig == nil {
		return errors.New("INVALID_TLS_CONFIG")
	}

	hostSigner, fp, err := LoadOrCreateHostKey(opt.HomeDir)
	if err != nil {
		return err
	}
	var allowedPK ssh.PublicKey
	if opt.AuthorizedPK != "" {
		pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(opt.AuthorizedPK))
		if err != nil {
			return errors.New("INVALID_ARGUMENT")
		}
		allowedPK = pk
	}

	sshCfg := &ssh.ServerConfig{
		// The SSH softwareversion field excludes the '-' separator.
		ServerVersion: "SSH-2.0-Norain_" + strings.ReplaceAll(version.Current, "-", "_"),
	}
	if opt.Password != "" {
		sshCfg.PasswordCallback = func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			uOK := subtle.ConstantTimeCompare([]byte(c.User()), []byte(opt.Username)) == 1
			pOK := subtle.ConstantTimeCompare(pass, []byte(opt.Password)) == 1
			if uOK && pOK {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("POLICY_DENIED")
		}
	}
	if allowedPK != nil {
		sshCfg.PublicKeyCallback = func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			uOK := subtle.ConstantTimeCompare([]byte(c.User()), []byte(opt.Username)) == 1
			if uOK && subtle.ConstantTimeCompare(key.Marshal(), allowedPK.Marshal()) == 1 {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("POLICY_DENIED")
		}
	}
	sshCfg.AddHostKey(hostSigner)

	allowFwd := map[string]bool{}
	for _, a := range opt.AllowForward {
		if norm, err := proto.NormalizeHostPort(a); err == nil {
			allowFwd[norm] = true
		}
	}

	ln, err := net.Listen("tcp", opt.Listen)
	if err != nil {
		return errors.New("LOCAL_CONFLICT")
	}
	if carrier == "tls" {
		cfg := opt.TLSConfig.Clone()
		cfg.MinVersion = tls.VersionTLS13
		cfg.MaxVersion = tls.VersionTLS13
		ln = tls.NewListener(ln, cfg)
	}
	defer ln.Close()
	if ready != nil {
		ready(ln.Addr().String(), fp)
	}

	var wg sync.WaitGroup
	wg.Go(func() { <-ctx.Done(); ln.Close() })
	sftpRoot := filepath.Join(opt.HomeDir, "files")

	for {
		raw, err := ln.Accept()
		if err != nil {
			break
		}
		wg.Go(func() {
			defer raw.Close()
			conn := raw
			if carrier == "nlan" {
				sess, err := nlan.HandshakeServer(raw, opt.CarrierPSK)
				if err != nil {
					return
				}
				conn = sess.OpenStreamConn(nlan.OpSSHCarrier, 1)
				defer conn.Close()
			}
			sConn, chans, reqs, err := ssh.NewServerConn(conn, sshCfg)
			if err != nil {
				return
			}
			defer sConn.Close()
			go ssh.DiscardRequests(reqs)

			for newCh := range chans {
				switch newCh.ChannelType() {
				case "session":
					ch, chReqs, err := newCh.Accept()
					if err != nil {
						continue
					}
					go handleSession(ch, chReqs, sftpRoot, opt.EnableExec)
				case "direct-tcpip":
					var payload struct {
						DestAddr string
						DestPort uint32
						OrigAddr string
						OrigPort uint32
					}
					if err := ssh.Unmarshal(newCh.ExtraData(), &payload); err != nil {
						_ = newCh.Reject(ssh.Prohibited, "invalid forward")
						continue
					}
					target := net.JoinHostPort(payload.DestAddr, strconv.Itoa(int(payload.DestPort)))
					norm, err := proto.NormalizeHostPort(target)
					if err != nil || !allowFwd[norm] {
						_ = newCh.Reject(ssh.Prohibited, "target not in allowlist")
						continue
					}
					up, err := net.Dial("tcp", target)
					if err != nil {
						_ = newCh.Reject(ssh.ConnectionFailed, err.Error())
						continue
					}
					ch, chReqs, err := newCh.Accept()
					if err != nil {
						up.Close()
						continue
					}
					go ssh.DiscardRequests(chReqs)
					go func() {
						defer ch.Close()
						defer up.Close()
						var rwg sync.WaitGroup
						rwg.Go(func() { _, _ = io.Copy(up, ch) })
						_, _ = io.Copy(ch, up)
						rwg.Wait()
					}()
				default:
					_ = newCh.Reject(ssh.UnknownChannelType, "unsupported channel")
				}
			}
		})
	}
	wg.Wait()
	return nil
}

func handleSession(ch ssh.Channel, reqs <-chan *ssh.Request, sftpRoot string, enableExec bool) {
	defer ch.Close()
	for req := range reqs {
		switch req.Type {
		case "subsystem":
			var sub struct{ Name string }
			if ssh.Unmarshal(req.Payload, &sub) == nil && sub.Name == "sftp" {
				_ = req.Reply(true, nil)
				ServeSFTP(ch, sftpRoot)
				return
			}
			_ = req.Reply(false, nil)
		case "exec":
			if !enableExec {
				_ = req.Reply(false, nil)
				continue
			}
			var execReq struct{ Command string }
			if ssh.Unmarshal(req.Payload, &execReq) != nil || strings.TrimSpace(execReq.Command) == "" {
				_ = req.Reply(false, nil)
				continue
			}
			_ = req.Reply(true, nil)
			var cmd *exec.Cmd
			if runtime.GOOS == "windows" {
				cmd = exec.Command("cmd.exe", "/C", execReq.Command)
			} else {
				cmd = exec.Command("/bin/sh", "-c", execReq.Command)
			}
			cmd.Stdout = ch
			cmd.Stderr = ch.Stderr()
			exitCode := uint32(0)
			if err := cmd.Run(); err != nil {
				exitCode = 1
			}
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{exitCode}))
			return
		case "shell":
			_ = req.Reply(true, nil)
			_, _ = fmt.Fprintln(ch, version.Product, "SSH-2.0 session ready (use exec or sftp subsystem).")
			return
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}
