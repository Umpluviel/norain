package network

import "norain.local/norain/internal/identity"

// LeaveRequest signs only this node's departure from its current roster.
func (n *Node) LeaveRequest() identity.LeaveRequest {
	return n.keys.Leave(n.roster)
}
