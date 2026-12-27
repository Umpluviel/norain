package desktop

import (
	"bufio"
	"context"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

//go:embed desktop.tcl
var tkScript []byte

// Use a fixed script and framed data on anonymous pipes. No field is a Tcl
// command, a shell fragment, or a command-line argument.
func sendFrame(w io.Writer, values ...string) error {
	fields := make([]string, len(values))
	for i, v := range values {
		fields[i] = base64.StdEncoding.EncodeToString([]byte(v))
	}
	_, err := fmt.Fprintln(w, strings.Join(fields, "\t"))
	return err
}
func receiveFrame(line string) (string, input, error) {
	fields := strings.Split(line, "\t")
	if len(fields) != 9 && len(fields) != 10 {
		return "", input{}, errors.New("INVALID_FRAME")
	}
	var f input
	var action string
	for i, dst := range []*string{&action, &f.Home, &f.Locator, &f.Port, &f.Endpoint, &f.Listen, &f.Allow, &f.Protocol, &f.Config} {
		b, e := base64.StdEncoding.DecodeString(fields[i])
		if e != nil || strings.ContainsRune(string(b), 0) {
			return "", input{}, errors.New("INVALID_FRAME")
		}
		*dst = strings.TrimSpace(string(b))
	}
	if len(fields) == 10 {
		b, e := base64.StdEncoding.DecodeString(fields[9])
		if e != nil || strings.ContainsRune(string(b), 0) {
			return "", input{}, errors.New("INVALID_FRAME")
		}
		f.OutboundInterface = strings.TrimSpace(string(b))
	}
	return action, f, nil
}
func runTk(exe string, script []byte, f input) error {
	dir, err := os.MkdirTemp("", "norain-tk-*")
	if err != nil {
		return err
	}
	defer os.Remove(dir)
	ui := filepath.Join(dir, "desktop.tcl")
	defer os.Remove(ui)
	if err = os.WriteFile(ui, script, 0600); err != nil {
		return err
	}
	launch := filepath.Join(dir, "start.tcl")
	defer os.Remove(launch)
	if err = os.WriteFile(launch, []byte("source -encoding utf-8 [file join [file dirname [info script]] desktop.tcl]\n"), 0600); err != nil {
		return err
	}
	cmd := exec.Command(exe, launch)
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := controller{lifetime: ctx}
	scan := bufio.NewScanner(out)
	scan.Buffer(make([]byte, 1024), 256<<10)
	choices := outboundInterfaces(f.OutboundInterface)
	var labels, names []string
	for _, choice := range choices {
		labels = append(labels, choice.Label)
		names = append(names, choice.Name)
	}
	err = sendFrame(in, f.Home, f.Locator, f.Port, f.Endpoint, f.Listen, f.Allow, f.Protocol, f.Config, strings.Join(protocols, "\n"), f.OutboundInterface, strings.Join(labels, "\n"), strings.Join(names, "\n"))
	for err == nil && scan.Scan() {
		action, x, e := receiveFrame(scan.Text())
		if e != nil {
			err = e
			break
		}
		if action == "exit" {
			break
		}
		v := c.update(action, x)
		err = sendFrame(in, v.Node, v.Forward, v.Carrier, v.Upload, v.Download, v.Detail, v.Notice, strconv.FormatBool(v.Owned), fmt.Sprint(v.UpRate), fmt.Sprint(v.DownRate), v.Mode, v.Summary)
	}
	cancel()
	_ = in.Close()
	if err != nil || scan.Err() != nil {
		_ = cmd.Process.Kill()
	}
	return errors.Join(err, scan.Err(), c.close(), cmd.Wait())
}
