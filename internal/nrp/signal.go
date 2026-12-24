package nrp

import (
	"errors"
	"regexp"
	"slices"
	"time"
)

var signalNamePattern = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,64}$`)

type SignalEvent struct {
	ID         string    `json:"signal_id"`
	From       string    `json:"from"`
	To         string    `json:"to"`
	Name       string    `json:"name"`
	Payload    string    `json:"payload,omitempty"`
	Path       string    `json:"path,omitempty"`
	ReceivedAt time.Time `json:"received_at"`
}

func ValidSignalName(name string) bool {
	return signalNamePattern.MatchString(name)
}

func (s *Service) recordSignal(ev SignalEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	const maxSignals = 256
	if len(s.signals) >= maxSignals {
		s.signals = s.signals[1:]
	}
	s.signals = append(s.signals, ev)
}

func (s *Service) listSignals() []SignalEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.signals)
}

func (s *Service) clearSignals() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.signals)
	s.signals = nil
	return n
}

func (s *Service) sendSignalLive(target, name, payload, pathMode string) (Object, error) {
	if !ValidSignalName(name) || len(payload) > 8192 {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	if target == "self" || target == s.node.Device {
		ev := SignalEvent{
			ID:         ID(),
			From:       s.node.Device,
			To:         s.node.Device,
			Name:       name,
			Payload:    payload,
			Path:       "local",
			ReceivedAt: time.Now().UTC(),
		}
		s.recordSignal(ev)
		return Object{"accepted": true, "signal": ev, "path": "local"}, nil
	}
	if !ValidDeviceID(target) {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	req := Object{
		"action":  "signal_recv",
		"name":    name,
		"payload": payload,
	}
	directAddr, relayAddr, hasDirect, hasRelay := s.locateTarget(target)
	if pathMode == "relay" {
		if !hasRelay {
			return nil, errors.New("TARGET_UNAVAILABLE")
		}
		rep, err := CallViaRelay(s.node, relayAddr, target, req)
		if err != nil {
			return nil, err
		}
		rep["path"] = "relay"
		rep["relay"] = relayAddr.Device
		return rep, nil
	}
	if hasDirect {
		if rep, err := Call(s.node, directAddr, req); err == nil {
			rep["path"] = "direct"
			return rep, nil
		}
		if pathMode == "direct" {
			return nil, errors.New("TARGET_UNAVAILABLE")
		}
	}
	if hasRelay {
		rep, err := CallViaRelay(s.node, relayAddr, target, req)
		if err != nil {
			return nil, err
		}
		rep["path"] = "relay"
		rep["relay"] = relayAddr.Device
		return rep, nil
	}
	return nil, errors.New("TARGET_UNAVAILABLE")
}
