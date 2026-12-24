// Command reference sends one NRP status frame to a loopback peer.
// The application handles platform-specific identity storage. This example
// builds and checks the wire message without using the NRP RPC client.
package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"

	"norain.local/norain/internal/nrp"
)

func status(home, target string, port int) (map[string]any, error) {
	if !nrp.ValidDeviceID(target) || port < 1 || port > 65535 {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	node, err := nrp.Load(home)
	if err != nil {
		return nil, err
	}
	conn, err := node.Dial(target, port)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	id := nrp.ID()
	body, err := json.Marshal(map[string]any{
		"version": 1, "network": node.Network, "action": "status", "operation_id": id,
	})
	if err != nil {
		return nil, err
	}
	frame := binary.BigEndian.AppendUint32(nil, uint32(len(body)))
	if _, err := conn.Write(append(frame, body...)); err != nil {
		return nil, err
	}
	var size uint32
	if err := binary.Read(conn, binary.BigEndian, &size); err != nil {
		return nil, err
	}
	if size == 0 || size > 16384 {
		return nil, errors.New("INVALID_LENGTH")
	}
	reply := make([]byte, size)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil, err
	}
	var result map[string]any
	if err := json.Unmarshal(reply, &result); err != nil {
		return nil, err
	}
	if result["device"] != target || result["version"] != float64(1) ||
		result["operation_id"] != id || result["state"] != "running" || result["tls"] != "TLS1.3" {
		return nil, errors.New("INVALID_RESPONSE")
	}
	return result, nil
}

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: reference HOME TARGET PORT")
		os.Exit(2)
	}
	port, err := strconv.Atoi(os.Args[3])
	if err != nil {
		fmt.Fprintln(os.Stderr, "INVALID_ARGUMENT")
		os.Exit(2)
	}
	result, err := status(os.Args[1], os.Args[2], port)
	if err == nil {
		err = json.NewEncoder(os.Stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
