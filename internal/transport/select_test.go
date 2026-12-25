package transport

import (
	"context"
	"errors"
	"slices"
	"testing"
)

func testSession() Session {
	return Session{
		Verified: true, Authorized: true,
		Local: Capabilities{true, 1500}, Peer: Capabilities{true, 1250},
		Confirmed: Capabilities{true, 1200},
	}
}

func TestSelection(t *testing.T) {
	unknown := errors.New("handshake failed")
	combined := errors.Join(ErrUnavailable, ErrRejected)
	for _, tc := range []struct {
		name    string
		mode    Mode
		need    Service
		udpErr  error
		want    State
		actual  Mode
		wantErr error
		calls   []Mode
	}{
		{"default", "", Stream, nil, Active, UDP, nil, []Mode{UDP}},
		{"force-tcp", TCP, Stream, nil, Active, TCP, nil, []Mode{TCP}},
		{"fallback", Auto, Stream, ErrUnavailable, Active, TCP, nil, []Mode{UDP, TCP}},
		{"force-udp", UDP, Stream, ErrUnavailable, Unavailable, "", ErrUnavailable, []Mode{UDP}},
		{"datagram", UDP, Datagram, nil, Active, UDP, nil, []Mode{UDP}},
		{"no-emulation", TCP, Datagram, nil, Unavailable, "", ErrUnavailable, nil},
		{"no-fallback", Auto, Datagram, ErrUnavailable, Unavailable, "", ErrUnavailable, []Mode{UDP}},
		{"identity", Auto, Stream, ErrRejected, Rejected, "", ErrRejected, []Mode{UDP}},
		{"unnegotiated", Auto, Stream, ErrNotNegotiated, NotNegotiated, "", ErrNotNegotiated, []Mode{UDP}},
		{"unknown", Auto, Stream, unknown, Rejected, "", unknown, []Mode{UDP}},
		{"combined", Auto, Stream, combined, Rejected, "", combined, []Mode{UDP}},
		{"invalid-mode", "quic", Stream, nil, Rejected, "", ErrInvalid, nil},
		{"invalid-service", Auto, "vpn", nil, Rejected, "", ErrInvalid, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []Mode
			d, err := Select(t.Context(), tc.mode, tc.need, func(_ context.Context, path Mode) (Session, error) {
				calls = append(calls, path)
				if path == UDP && tc.udpErr != nil {
					return Session{}, tc.udpErr
				}
				return testSession(), nil
			})
			if err != tc.wantErr || d.State != tc.want || d.Actual != tc.actual || !slices.Equal(calls, tc.calls) {
				t.Fatalf("decision=%+v err=%v calls=%v", d, err, calls)
			}
			if (len(calls) == 2) != (d.Fallback == "udp_unavailable") {
				t.Fatalf("unexpected fallback: %+v", d)
			}
			if (d.CheckDatagram(nil) == nil) != (tc.need == Datagram && tc.want == Active) {
				t.Fatalf("invalid datagram admission: %+v", d)
			}
		})
	}
}

func TestServiceNegotiation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Session)
		need   Service
		want   State
	}{
		{"identity", func(s *Session) { s.Verified = false }, Stream, Rejected},
		{"authorization", func(s *Session) { s.Authorized = false }, Datagram, Rejected},
		{"peer-stream", func(s *Session) { s.Peer.Stream = false }, Stream, NotNegotiated},
		{"transport-stream", func(s *Session) { s.Confirmed.Stream = false }, Stream, NotNegotiated},
		{"local-packets", func(s *Session) { s.Local.DatagramBytes = 0 }, Datagram, NotNegotiated},
		{"peer-packets", func(s *Session) { s.Peer.DatagramBytes = 0 }, Datagram, NotNegotiated},
		{"transport-packets", func(s *Session) { s.Confirmed.DatagramBytes = 0 }, Datagram, NotNegotiated},
		{"streams-only", func(s *Session) { s.Peer.DatagramBytes = 0 }, Stream, Active},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testSession()
			tc.change(&s)
			d, err := Select(t.Context(), Auto, tc.need, func(_ context.Context, m Mode) (Session, error) {
				if m != UDP {
					t.Fatal("unexpected fallback")
				}
				return s, nil
			})
			if d.State != tc.want || (err == nil) != (tc.want == Active) || (d.Actual != "") != (tc.want == Active) || d.Limit != 0 {
				t.Fatalf("decision=%+v err=%v", d, err)
			}
		})
	}
}

func TestCancellationAndFallbackFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	d, err := Select(ctx, Auto, Stream, func(_ context.Context, m Mode) (Session, error) {
		if m != UDP {
			t.Fatal("retried after cancellation")
		}
		cancel()
		return Session{}, ErrUnavailable
	})
	if err != context.Canceled || d.Actual != "" {
		t.Fatalf("%+v %v", d, err)
	}
	d, err = Select(ctx, Auto, Stream, func(context.Context, Mode) (Session, error) {
		t.Fatal("started probe after cancellation")
		return Session{}, nil
	})
	if err != context.Canceled || d.Actual != "" {
		t.Fatalf("%+v %v", d, err)
	}
	d, err = Select(t.Context(), Auto, Stream, func(_ context.Context, m Mode) (Session, error) {
		if m == UDP {
			return Session{}, ErrUnavailable
		}
		return Session{}, ErrRejected
	})
	if err != ErrRejected || d.Actual != "" || d.State != Rejected || d.Fallback == "" {
		t.Fatalf("%+v %v", d, err)
	}
}
