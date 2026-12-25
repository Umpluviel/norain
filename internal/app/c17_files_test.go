//go:build norain_crosshost

package app

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/transfer"
)

const (
	c03Upload    = "上传 样本.bin"
	c03Download  = "下载 样本.bin"
	c03PushBytes = 65537
	c03PullBytes = 98317
	c03GrantTTL  = 120
)

func c03RandomFile(t *testing.T, path string, size int) string {
	t.Helper()
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.Write(data)
	if closeErr := f.Close(); err != nil || closeErr != nil {
		t.Fatalf("write generated sample: %v, %v", err, closeErr)
	}
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func c03FileCall(t *testing.T, node *nrp.Node, addr nrp.Address, req nrp.Object) nrp.Object {
	t.Helper()
	reply, err := nrp.Call(node, addr, req)
	if err != nil {
		t.Fatalf("%s %s: %v", node.Device, req["action"], err)
	}
	return reply
}

// File contents always use NRP. The control channel exchanges only step
// names, grant IDs and the independently computed file digests.
func c03FilesWindows(t *testing.T, w *c17Wire, c1 *nrp.Node, ca nrp.Address, s1 *nrp.Node, sa nrp.Address) {
	c03FileSender(t, c1, ca, s1, sa, func(step c17Frame) c17Frame {
		w.send(step)
		return w.next(t, "files-ok")
	})
}

func c03FilesLinux(t *testing.T, w *c17Wire, c2 *nrp.Node, ca nrp.Address) {
	handle := c03FileReceiver(t, c2, ca)
	for _, kind := range []string{"files-ready", "file_write", "file_read", "files-verified"} {
		w.send(handle(w.next(t, kind)))
	}
}

func c03FileReceiver(t *testing.T, c2 *nrp.Node, addr nrp.Address) func(c17Frame) c17Frame {
	t.Helper()
	dir := filepath.Join(c2.Home, "files")
	downHash := c03RandomFile(t, filepath.Join(dir, c03Download), c03PullBytes)
	var grants []string
	call := func(req nrp.Object) nrp.Object { return c03FileCall(t, c2, addr, req) }
	return func(step c17Frame) c17Frame {
		reply := c17Frame{Kind: "files-ok"}
		switch step.Kind {
		case "files-ready":
			reply.Target = downHash
		case "file_read", "file_write":
			if step.Kind == "file_write" {
				if _, err := os.Lstat(filepath.Join(dir, c03Upload)); !os.IsNotExist(err) {
					t.Fatalf("unauthorized upload published: %v", err)
				}
			}
			list, _ := call(nrp.Object{"action": "requests_list"})["grants"].([]any)
			found := false
			for _, item := range list {
				g, _ := item.(nrp.Object)
				if step.Grant != "" && g["id"] == step.Grant && g["status"] == "pending" &&
					g["network"] == c2.Network && g["actor"] == "C1" && g["target"] == "C2" &&
					g["action"] == step.Kind && g["ttl_seconds"] == float64(c03GrantTTL) {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("missing expected pending %s grant", step.Kind)
			}
			g, _ := call(nrp.Object{"action": "grant_approve", "id": step.Grant})["grant"].(nrp.Object)
			if g["status"] != "approved" || g["id"] != step.Grant {
				t.Fatal("file grant not approved")
			}
			grants = append(grants, step.Grant)
		case "files-verified":
			hash, n, err := transfer.FileDigest(filepath.Join(dir, c03Upload))
			if err != nil || hash != step.Target || n != c03PushBytes {
				t.Fatalf("C2 upload digest mismatch: %d bytes, %v", n, err)
			}
			rec, ok, err := transfer.GetReceipt(c2.Home, "c03-upload", "")
			if err != nil || !ok || rec.Actor != "C1" || rec.TargetRel != c03Upload || rec.Status != "completed" ||
				rec.SHA256 != hash || rec.VerifiedBytes != n || rec.OperationID == "" {
				t.Fatalf("invalid C2 receipt: %v", err)
			}
			if len(grants) != 2 {
				t.Fatal("expected two independent file grants")
			}
			for _, id := range grants {
				g, _ := call(nrp.Object{"action": "grant_revoke", "id": id})["grant"].(nrp.Object)
				if g["status"] != "revoked" {
					t.Fatal("file grant not revoked")
				}
			}
			reply.Target = hash
			fmt.Fprintf(os.Stderr, "C03 C2 received=%d sha256=%s receipt=completed source=%d sha256=%s grants=revoked\n", n, hash, c03PullBytes, downHash)
		default:
			t.Fatal("unexpected C03 file step")
		}
		return reply
	}
}

func c03FileSender(t *testing.T, c1 *nrp.Node, ca nrp.Address, s1 *nrp.Node, sa nrp.Address, exchange func(c17Frame) c17Frame) {
	t.Helper()
	work := t.TempDir()
	src, dst := filepath.Join(work, c03Upload), filepath.Join(work, c03Download)
	upHash := c03RandomFile(t, src, c03PushBytes)
	downHash := exchange(c17Frame{Kind: "files-ready"}).Target
	relayBytes := func() float64 {
		rep := c03FileCall(t, s1, sa, nrp.Object{"action": "status"})
		n, ok := rep["relay_bytes"].(float64)
		if !ok {
			t.Fatal("missing relay counter")
		}
		return n
	}
	before := relayBytes()
	for index, job := range []struct {
		grant, id, hash string
		size            int
		req             nrp.Object
	}{
		{"file_write", "c03-upload", upHash, c03PushBytes, nrp.Object{"action": "transfer_send", "source": src, "target_rel": c03Upload}},
		{"file_read", "c03-download", downHash, c03PullBytes, nrp.Object{"action": "transfer_get", "source_rel": c03Download, "dest": dst}},
	} {
		phaseStart := relayBytes()
		job.req["target"], job.req["path"], job.req["task_id"] = "C2", "relay", job.id+"-denied"
		if _, err := nrp.Call(c1, ca, job.req); err == nil || err.Error() != "GRANT_REQUIRED" {
			t.Fatalf("expected %s denial: %v", job.grant, err)
		}
		if _, err := os.Lstat(dst); !os.IsNotExist(err) {
			t.Fatalf("unexpected download before approval: %v", err)
		}
		r := c03FileCall(t, c1, ca, nrp.Object{"action": "request_send", "target": "C2", "grant_action": job.grant, "ttl_seconds": c03GrantTTL})
		g, _ := r["grant"].(nrp.Object)
		id, _ := g["id"].(string)
		if id == "" || g["status"] != "pending" {
			t.Fatal("missing file grant request")
		}
		exchange(c17Frame{Kind: job.grant, Grant: id})
		dataStart := relayBytes()
		job.req["task_id"] = job.id
		rep := c03FileCall(t, c1, ca, job.req)
		if rep["status"] != "completed" || rep["path"] != "relay" || rep["relay"] != "S1" || rep["tls"] != "TLS1.3" ||
			rep["verified_bytes"] != float64(job.size) || rep["sha256"] != job.hash || rep["task_id"] != job.id {
			t.Fatalf("invalid transfer result for %s", job.id)
		}
		// relay_bytes counts encrypted data in both directions, once each
		// direction closes. Keep these observations separate from verified files.
		until := time.Now().Add(5 * time.Second)
		for {
			delta := relayBytes() - dataStart
			if delta >= float64(job.size) {
				fmt.Fprintf(os.Stderr, "C03 segment=%02d verified_bytes=%d control_relay_delta=%.0f transfer_relay_delta=%.0f\n", index+1, job.size, dataStart-phaseStart, delta)
				break
			}
			if time.Now().After(until) {
				t.Fatalf("relay progress segment=%02d delta=%.0f", index+1, delta)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	hash, n, err := transfer.FileDigest(dst)
	if err != nil || n != c03PullBytes || hash != downHash {
		t.Fatalf("C1 download digest mismatch: %d bytes, %v", n, err)
	}
	if exchange(c17Frame{Kind: "files-verified", Target: upHash}).Target != upHash {
		t.Fatal("C2 did not confirm the upload")
	}
	delta := relayBytes() - before
	if delta < c03PushBytes+c03PullBytes {
		t.Fatalf("insufficient relay traffic: %.0f", delta)
	}
	fmt.Fprintf(os.Stderr, "C03 C1 sent=%d sha256=%s received=%d sha256=%s relay=S1 tls=TLS1.3 relay_bytes_delta=%.0f read_denied=true write_denied=true\n", c03PushBytes, upHash, n, hash, delta)
}

func TestC03FilesLoopback(t *testing.T) {
	root := filepath.Join(t.TempDir(), "lab")
	if _, err := nrp.Init(root); err != nil {
		t.Fatal(err)
	}
	s1, sa := c17Node(t, filepath.Join(root, "S1"), nrp.TCPPolicy{})
	c1, a1 := c17Node(t, filepath.Join(root, "C1"), nrp.TCPPolicy{})
	c2, a2 := c17Node(t, filepath.Join(root, "C2"), nrp.TCPPolicy{})
	for _, client := range []*nrp.Node{c1, c2} {
		addr, err := nrp.Local(client)
		if err != nil {
			t.Fatal(err)
		}
		c03FileCall(t, client, addr, nrp.Object{"action": "connect", "locator": "S1@" + strconv.Itoa(sa.Port)})
	}
	c03FileSender(t, c1, a1, s1, sa, c03FileReceiver(t, c2, a2))
}
