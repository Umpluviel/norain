//go:build linux && tunguardguest

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// Two independent mesh owners and two clients deliberately reuse virtual
// addresses, device names and filenames. A system TUN at 10.66.0.1 stays up.
func multiple() {
	const owners, clients = "/A", "/clients"
	nets := []string{"Red", "Blue"}
	run := func(root, network string, args ...string) string {
		return cli(root, append([]string{"-network", network}, args...)...)
	}
	fingerprint := func(root, n string) string {
		_, id, ok := strings.Cut(run(root, n, "network", "id"), "id=")
		require(ok && len(id) == 64, "missing fingerprint")
		return id
	}
	for i, n := range nets {
		cli(owners, "networks", "add", n)
		cli(clients, "networks", "add", n)
		run(owners, n, "network", "create", "-name", "Owner", "-addr", fmt.Sprintf("127.0.0.1:%d", 43110+i))
		run(clients, n, "network", "request", "-name", "Client")
		run(owners, n, "network", "invite", "-id", fingerprint(clients, n), "-file", clients+"/networks/"+n+"/Client.request")
		run(clients, n, "network", "join", "-id", fingerprint(owners, n), "-file", owners+"/networks/"+n+"/network.nri")
	}
	require(fingerprint(owners, "Red") != fingerprint(owners, "Blue") && fingerprint(clients, "Red") != fingerprint(clients, "Blue"), "identity reused across networks")
	for _, root := range []string{owners, clients} {
		cli(root, "networks", "start", "-loopback", "-family", "4")
	}
	for _, n := range nets {
		await(func() bool {
			var s struct {
				IP    string
				Peers []struct {
					IP, Name, Path string
					Control        bool
				}
			}
			must(json.Unmarshal([]byte(run(owners, n, "status", "-json")), &s))
			return s.IP == "10.66.0.1" && len(s.Peers) == 1 && s.Peers[0].Name == "Client" && s.Peers[0].IP == "10.66.0.2" && s.Peers[0].Control && strings.HasPrefix(s.Peers[0].Path, "direct/udp4")
		}, "direct path "+n)
	}
	fmt.Println("PASS five simultaneous cores, two independent userspace meshes with identical virtual addresses and member names, one system TUN")
	for _, direction := range []bool{true, false} {
		from, to, peer := owners, clients, "Client"
		if !direction {
			from, to, peer = clients, owners, "Owner"
		}
		ids := map[string]string{}
		expected := map[string][32]byte{}
		for _, n := range nets {
			payload := bytes.Repeat([]byte(n+peer), 32769)
			expected[n] = sha256.Sum256(payload)
			file := from + "/networks/" + n + "/same.bin"
			must(os.WriteFile(file, payload, 0600))
			ids[n] = run(from, n, "file", "send", "-to", peer, file)
			require(ids[n] != "" && !strings.Contains(ids[n], "/"), "invalid transfer id")
		}
		require(ids["Red"] != ids["Blue"], "unexpected task ID collision")
		for i, n := range nets {
			id, other := ids[n], ids[nets[1-i]]
			await(func() bool {
				var rows []struct{ ID, State string }
				must(json.Unmarshal([]byte(run(to, n, "file", "list")), &rows))
				seen := false
				for _, row := range rows {
					require(row.ID != other, "job visible to a different network")
					seen = seen || row.ID == id && row.State == "pending"
				}
				return seen
			}, "isolated pending job "+n)
			invoke("未找到文件任务", "/norain3", "-dir", to, "-network", n, "file", "show", other)
			run(to, n, "file", "accept", id, "/tmp")
		}
		for _, n := range nets {
			await(func() bool { _, err := os.Stat("/tmp/Norain-" + ids[n] + "/same.bin"); return err == nil }, "delivery "+n)
			got := sha256.Sum256([]byte(read("/tmp/Norain-" + ids[n] + "/same.bin")))
			require(got == expected[n], "wrong network received content")
		}
		fmt.Println("PASS two same-name files to", peer, "with distinct SHA256, foreign job invisible")
	}
	for _, root := range []string{clients, owners} {
		cli(root, "networks", "stop")
	}
	require(strings.Contains(cli(owners, "status", "-json"), "10.66.0.1") && !absent("private0"), "batch stop affected independent TUN")
	fmt.Println("PASS userspace batch stop leaves system TUN and default owner online")
}
