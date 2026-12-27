package app

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/platform"
	"norain.local/norain/internal/proto"
	"norain.local/norain/internal/statefile"
)

type forwardRuntime struct {
	OutboundInterface string         `json:"outbound_interface,omitempty"`
	Failover          *ExitSelection `json:"failover,omitempty"`
	accountingSample  overviewChannel
	proto.ForwardSnapshot
	SystemProxy bool      `json:"system_proxy"`
	Transport   string    `json:"transport,omitempty"`
	Instance    string    `json:"instance"`
	Updated     time.Time `json:"updated_at"`
	Listen      string    `json:"listen"`
	Protocol    string    `json:"remote_protocol"`
	Endpoint    string    `json:"remote_endpoint"`
}

func readForwardRuntime(path string) (forwardRuntime, error) {
	var state forwardRuntime
	data, _, err := statefile.ReadSnapshot(path, 64<<10)
	if err != nil {
		return state, err
	}
	if json.Unmarshal(data, &state) != nil || state.Instance == "" || state.Listen == "" || state.Updated.IsZero() {
		return state, errors.New("INVALID_RUNTIME")
	}
	var sample proxySample
	if json.Unmarshal(data, &sample) == nil {
		state.accountingSample = overviewChannel{State: "running", UDP: sample.UDP}
		if path, ok := sample.Paths["nrp"]; ok && len(sample.Exits) == 0 && path.used() {
			path.Path = "nrp"
			state.accountingSample.Paths = []overviewPath{path}
		}
	}
	return state, nil
}

func forwardStatus(home string) Result {
	st, err := readForwardRuntime(filepath.Join(home, "forward-runtime.json"))
	if os.IsNotExist(err) {
		return Result{"state": "stopped"}
	}
	if age := time.Since(st.Updated); err != nil || age < 0 || age > 3*time.Second {
		return Result{"state": "unknown"}
	}
	return Result{"state": "running", "stats": st}
}

func (p forwardPlan) serve(parent context.Context, ready func(string)) (Result, error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	var path string
	if p.home != "" {
		if err := os.MkdirAll(p.home, 0700); err != nil {
			return nil, err
		}
		lock, err := nrp.LockForward(p.home)
		if err != nil {
			return nil, err
		}
		defer lock.Close()
		path = filepath.Join(p.home, "forward-runtime.json")
		if _, err := readForwardRuntime(path); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	}
	st := forwardRuntime{OutboundInterface: p.outboundInterface, SystemProxy: p.systemProxy, Transport: p.options.Transport, Instance: nrp.ID(), Protocol: p.options.RemoteProtocol, Endpoint: p.options.RemoteEndpoint}
	publish := func() error {
		st.Failover = p.pair.snapshot()
		st.ForwardSnapshot = p.options.Stats.Snapshot()
		st.Updated = time.Now().UTC()
		return nrp.Save(path, st)
	}
	owns := func() (bool, error) {
		current, err := readForwardRuntime(path)
		return err == nil && current.Instance == st.Instance, err
	}
	var done chan error
	var startErr error
	var restore func() error
	err := proto.ServeForward(ctx, p.options, func(addr string) {
		st.Listen = addr
		if p.systemProxy {
			restore, startErr = platform.EnableProxy(addr, cancel)
			if startErr != nil {
				cancel()
				return
			}
		}
		if path != "" {
			if startErr = publish(); startErr != nil {
				cancel()
				return
			}
			done = make(chan error, 1)
			go func() {
				tick := time.NewTicker(500 * time.Millisecond)
				defer tick.Stop()
				for {
					select {
					case <-ctx.Done():
						done <- nil
						return
					case <-tick.C:
						if own, e := owns(); !own {
							done <- errors.Join(errors.New("RUNTIME_CHANGED"), e)
							cancel()
							return
						}
						if e := publish(); e != nil {
							done <- e
							cancel()
							return
						}
					}
				}
			}()
		}
		if ready != nil {
			ready(addr)
		}
	})
	cancel()
	if restore != nil {
		if cleanup := restore(); cleanup != nil {
			err = errors.Join(cleanup, err)
		}
	}
	if done != nil {
		err = errors.Join(err, <-done)
		if own, e := owns(); e != nil && !os.IsNotExist(e) {
			err = errors.Join(err, e)
		} else if own {
			err = errors.Join(err, os.Remove(path))
		}
	}
	return Result{"state": "stopped", "failover": p.pair.snapshot(), "transport": st.Transport, "listen": st.Listen, "remote_endpoint": st.Endpoint, "stats": p.options.Stats.Snapshot()}, errors.Join(err, startErr)
}
