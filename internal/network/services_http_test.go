package network

import "testing"

// A runtime can be closed immediately after construction, before its
// HTTP worker has ever been scheduled. Reuse the same userspace stack.
func TestMemberServiceImmediateRestart(t *testing.T) {
	keys, r := group(t, 1, true)
	n := start(t, keys[0], r, Options{Family: "4"})
	for attempt := 0; attempt < 20; attempt++ {
		service, err := n.ServeMembers(nil)
		if err != nil {
			t.Fatalf("restart %d: %v", attempt, err)
		}
		if err := service.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
