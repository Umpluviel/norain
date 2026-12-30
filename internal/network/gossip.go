package network

import (
	"context"
	"errors"
	"time"

	"norain.local/norain/internal/identity"
)

const rosterFlushTimeout = 1500 * time.Millisecond

// PublishRoster announces a locally committed successor before the old
// connections disappear. There is no next startup for a dissolved network.
// A completed write is not proof that the peer received or saved the update.
func (n *Node) PublishRoster(next identity.Roster) error {
	if err := next.VerifySuccessor(n.roster); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(n.ctx, rosterFlushTimeout)
	defer cancel()
	queued := make(chan []chan error, 1)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case n.events <- func() {
		if ctx.Err() == nil {
			queued <- n.queueRoster(next, nil)
		}
	}:
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case writes := <-queued:
		return waitRosterWrites(ctx, writes)
	}
}

// Called from the event loop after validating and saving a peer's update.
// The socket writers run independently, so no callback into the loop is
// required. A slow connection cannot hold up revocation indefinitely.
func (n *Node) publishRoster(next identity.Roster, source *link) {
	ctx, cancel := context.WithTimeout(n.ctx, rosterFlushTimeout)
	defer cancel()
	_ = waitRosterWrites(ctx, n.queueRoster(next, source))
}

// Only the event loop reads links or their negotiated capabilities.
func (n *Node) queueRoster(next identity.Roster, source *link) []chan error {
	var writes []chan error
	for _, l := range n.links {
		if l == source || l.agreed.state == "incompatible" || next.Authority != nil && !l.agreed.supportsGovernance(next.Shared()) {
			continue
		}
		// Never block the socket writer if our flush deadline has passed.
		done := make(chan error, 1)
		writes = append(writes, done)
		select {
		case l.out <- message{Roster: &next, written: done}:
		default:
			done <- errors.New("成员表发送队列已满")
		}
	}
	return writes
}

func waitRosterWrites(ctx context.Context, writes []chan error) error {
	var first error
	for _, done := range writes {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-done:
			if first == nil {
				first = err
			}
		}
	}
	return first
}
