package app

import (
	"norain.local/norain/internal/proto"
)

// These are independent local observations. Never subtract one process's
// counters from another's, or substitute totals (including direct traffic)
// for the NRP path. Missing or partial samples remain unavailable.
const accountingNote = "客户端按向隧道和本地应用套接字成功写入计数，出口按向目标套接字和回程通道成功写入计数。各为本机当前进程累计，均不保证对端应用收到。撤权立即中断，原值不扣固定字节。"

func accountingSide(exit bool, tx, rx *uint64) Result {
	if tx == nil || rx == nil {
		return Result{"state": "unavailable"}
	}
	if exit {
		return Result{"state": "available", "bytes_in": *tx, "bytes_out": *rx}
	}
	return Result{"state": "available", "bytes_sent": *tx, "bytes_received": *rx}
}

func accountingView(mode string, forward, exit, udpExit overviewChannel) Result {
	if mode == "" {
		mode = "both"
	}
	out := Result{"mode": mode, "note": accountingNote}
	if mode != "exit" {
		client := accountingSide(false, nil, nil)
		udp := accountingSide(false, nil, nil)
		if forward.State == "running" {
			for _, path := range forward.Paths {
				if path.Path == "nrp" && !forward.multipleExits {
					client = accountingSide(false, path.Sent, path.Received)
				}
			}
			if forward.UDP != nil && forward.UDP.Enabled {
				udp = accountingSide(false, forward.UDP.Sent, forward.UDP.Received)
			}
		}
		client["udp"] = udp
		out["client"] = client
	}
	if mode != "client" {
		side := func(c overviewChannel) Result {
			if c.State != "running" {
				return accountingSide(true, nil, nil)
			}
			return accountingSide(true, c.Received, c.Sent)
		}
		server := side(exit)
		server["udp"] = side(udpExit)
		out["exit"] = server
	}
	return out
}

func snapshotAccounting(mode string, s proto.ForwardSnapshot) Result {
	f := overviewChannel{State: "running"}
	if p, ok := s.Paths["nrp"]; ok && len(s.Exits) == 0 && p.Connected > 0 {
		f.Paths = []overviewPath{{Path: "nrp", Sent: &p.BytesSent, Received: &p.BytesReceived}}
	}
	if s.UDP.Enabled {
		f.UDP = &overviewUDP{Enabled: true, Sent: &s.UDP.BytesSent, Received: &s.UDP.BytesReceived}
	}
	return accountingView(mode, f, overviewChannel{}, overviewChannel{})
}
