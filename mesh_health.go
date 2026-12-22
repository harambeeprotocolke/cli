package main

import (
	"encoding/hex"
	"net/http"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/node"
)

func hexEncoding(h hash.H256) string { return hex.EncodeToString(h[:]) }

// MountMeshHealth registers GET /api/v1/mesh/health: an orchestrator-facing
// readiness probe for the replicated core state.
//
// /api/v1/status answers "this node is alive". This answers "this node's core
// state is actually replicated" and returns 503 when it is not, so a load
// balancer or compose healthcheck can hold traffic off a node whose hns is at
// one mother out of three. Liveness must not be used as readiness: a node that
// is up but not durable loses the mesh's state on the next failure, and that
// failure is silent until it happens.
func MountMeshHealth(n *node.Node) {
	n.RegisterHandler("/api/v1/mesh/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ready, core := n.CoreReplication()
		chainID, expectedID, protocolOK, protocolKnown := n.ProtocolStatus()
		// A node running code the chain does not pin is not ready to serve,
		// even if its replication counts look fine: it would execute a
		// different hns/gateway than its peers.
		ready = ready && protocolOK
		status := http.StatusOK
		if !ready {
			status = http.StatusServiceUnavailable
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		writeAPIJSON(w, map[string]any{
			"ready":                ready,
			"node_id":              n.NodeID(),
			"mesh_nodes":           n.ReachableNodes(),
			"bonds_at_risk":        n.BondsAtRisk(),
			"protocol_ok":          protocolOK,
			"protocol_known":       protocolKnown,
			"protocol_id":          hexEncoding(chainID),
			"expected_protocol_id": hexEncoding(expectedID),
			"core":                 core,
		})
	})
}
