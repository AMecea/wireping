package cluster

import (
	"crypto/hmac"
	"crypto/sha256"
)

// Derive returns a key for one purpose, which is the same on all nodes.
func (n *Node) Derive(purpose string) []byte {
	h := hmac.New(sha256.New, n.id.ClusterKey)
	h.Write([]byte("wireping " + purpose))
	return h.Sum(nil)
}
