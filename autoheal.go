package main

import (
	"context"
	"encoding/json"
	"log"
	"time"

	"github.com/harambeeprotocolke/core/node"
	"github.com/harambeeprotocolke/core/types"
)

// Boot auto-heal for the no-genesis equal-peers dev mesh (SDD §9.2).
//
// After a mesh restart, three things can be broken while every node still
// "looks up" (this exact failure bit us on 2026-09-30 — see deploy.md §6):
//
//  1. The core set (hb, hns, gateway, apps) are missing: --no-genesis boots
//     found nothing, and the operator's found-core call is a manual step.
//  2. A re-founded `hns` starts with EMPTY state — every HNS name record is
//     gone even though the app processes themselves persist in the chain
//     (each app process carries its HNS name in Process.Name — a chain fact).
//  3. A node that booted BEFORE `hns` was (re-)founded registers the hns
//     process via spawn gossip but never receives its message logs (passive
//     gossip is mothers-only) — it cannot resolve ANY name ("unknown name")
//     until it re-pulls the stream.
//
// Heal rules:
//   - The SEED (zero-peer node) is the designated healer: it re-founds the
//     core set (idempotent) and re-registers HNS names for every known app
//     process. Exactly one node must found — if followers also called
//     FoundCoreProcesses we would mint duplicate spawn logs (the known
//     dual-executor slot-1 fork), so followers NEVER found.
//   - Followers self-heal by re-pulling the FULL stream from the seed
//     (GenesisSyncBestEffort — dedup makes re-pulls a no-op): this delivers
//     the fresh core spawns, the hns name records, and any logs they missed
//     while they were boot-synced blind.
//
// Everything is bounded, idempotent, and logged; heal failures never take
// the node down (dev convenience, not consensus).

const (
	healCoreCheckEvery = 10 * time.Second
	healCoreMaxWait    = 2 * time.Minute
	healFoundRetry     = 15 * time.Second
	healFoundMaxTries  = 10
)

// runAutoHeal launches the boot heal in the background. seed is this node's
// bootstrap peer URL ("" for the seed itself).
func runAutoHeal(n *node.Node, seed string) {
	go func() {
		if seed == "" {
			healSeed(n)
		} else {
			healFollower(n, seed)
		}
	}()
}

// healSeed runs on the zero-peer node: found the core set if missing, then
// rebuild the HNS name records for every app process on the chain.
func healSeed(n *node.Node) {
	if corePresent(n) {
		log.Printf("node %s: auto-heal: core set present — nothing to found", n.ID)
	} else {
		log.Printf("node %s: auto-heal: core set missing — re-founding (designated healer: zero-peer seed)", n.ID)
		for i := 0; i < healFoundMaxTries; i++ {
			err := n.FoundCoreProcesses()
			if err == nil {
				log.Printf("node %s: auto-heal: core set founded", n.ID)
				break
			}
			// Partial founding (prefix gap while gossip settles) is the
			// expected failure — FoundCoreProcesses is idempotent, retry.
			log.Printf("node %s: auto-heal: found-core attempt %d/%d: %v", n.ID, i+1, healFoundMaxTries, err)
			time.Sleep(healFoundRetry)
		}
		if !corePresent(n) {
			log.Printf("node %s: auto-heal: giving up on founding core after %d tries (operator can POST /api/v1/found-core)", n.ID, healFoundMaxTries)
			return
		}
	}
	healHNSNames(n)
}

// healHNSNames re-registers every app process's HNS name against a FRESH
// (empty) hns state. Surviving records are left alone unless their target
// drifted from the process ID.
func healHNSNames(n *node.Node) {
	// Give the fresh hns's spawn/renounce commits a moment to land so the
	// first register doesn't race the process coming up.
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := n.State("hns"); ok {
			break
		}
		time.Sleep(2 * time.Second)
	}
	if _, ok := n.State("hns"); !ok {
		log.Printf("node %s: auto-heal: hns state never appeared — skipping name rebinding", n.ID)
		return
	}

	type binding struct{ name, pid string }
	var need []binding
	for _, pid := range n.Engine.Processes() {
		p, ok := n.Engine.GetProcess(pid)
		if !ok || p.ModuleFormat != types.ModuleFormatAppProcess || p.Name == "" {
			continue
		}
		need = append(need, binding{name: p.Name, pid: pid})
	}
	if len(need) == 0 {
		log.Printf("node %s: auto-heal: no named app processes — nothing to rebind", n.ID)
		return
	}

	st, _ := n.State("hns")
	fee := uint64(1_000_000_000_000_000) // banded LOW minimum
	for _, b := range need {
		raw, exists := st["n:"+b.name]
		if !exists {
			if _, err := n.Submit("hns", "register "+b.name, fee); err != nil {
				log.Printf("node %s: auto-heal: register %s: %v", n.ID, b.name, err)
				continue
			}
		}
		target := "process:" + b.pid
		var rec types.NameRecord
		if exists && json.Unmarshal(raw, &rec) == nil && rec.Target == target {
			log.Printf("node %s: auto-heal: %s → %s already bound", n.ID, b.name, target[:8+8])
			continue
		}
		if _, err := n.Submit("hns", "settarget "+b.name+" "+target, fee); err != nil {
			// A surviving record owned by an external wallet (deploy-hub)
			// refuses our settarget — that is correct I-NAME-2 behavior.
			log.Printf("node %s: auto-heal: settarget %s: %v", n.ID, b.name, err)
			continue
		}
		log.Printf("node %s: auto-heal: rebound %s → %s", n.ID, b.name, target[:8+8])
	}
	log.Printf("node %s: auto-heal: HNS names restored for %d app process(es)", n.ID, len(need))
}

// healFollower runs on every node WITH a seed: while the core set are
// missing, re-pull the full stream from the seed (the seed's own auto-heal
// founds them; the pull picks the spawns up as soon as they commit). Also
// catches the "registered but blind" case: hns present with EMPTY state
// while named app processes exist on the chain.
func healFollower(n *node.Node, seed string) {
	deadline := time.Now().Add(healCoreMaxWait)
	for time.Now().Before(deadline) {
		if corePresent(n) {
			break
		}
		log.Printf("node %s: auto-heal: core set missing — re-pulling stream from %s", n.ID, seed)
		if err := n.GenesisSyncBestEffort(context.Background(), seed); err != nil {
			log.Printf("node %s: auto-heal: resync from %s: %v", n.ID, seed, err)
		}
		time.Sleep(healCoreCheckEvery)
	}
	if !corePresent(n) {
		log.Printf("node %s: auto-heal: core set still missing after %v (seed may be down) — will heal on demand via POST /api/v1/resync", n.ID, healCoreMaxWait)
		return
	}
	// Registered-but-blind check: hns state empty while named apps exist.
	// The seed binds names a beat AFTER founding the core, and a node that
	// never becomes an hns mother only ever gets name records by replaying
	// the stream — so keep re-pulling on a slow cadence until names show up
	// locally (bounded; non-mothers keep their empty hns state by design
	// unless they replayed the records themselves).
	for i := 0; i < 12; i++ { // 12 × 15s = 3 min ceiling
		time.Sleep(15 * time.Second)
		st, ok := n.State("hns")
		if ok && len(st) > 0 {
			return // name records present — resolution will work
		}
		if !hasNamedAppProcesses(n) {
			return // nothing to resolve on this chain
		}
		log.Printf("node %s: auto-heal: hns state still empty — re-pulling stream from %s", n.ID, seed)
		if err := n.GenesisSyncBestEffort(context.Background(), seed); err != nil {
			log.Printf("node %s: auto-heal: resync from %s: %v", n.ID, seed, err)
		}
	}
}

// corePresent reports whether every core process is registered. `apps` is
// NOT in the set: apps live in their own processes behind hns names now, so
// requiring the legacy registry would make every fresh mesh look incomplete
// and resync forever.
func corePresent(n *node.Node) bool {
	for _, id := range []string{"hb", "hns", "gateway", "stakevault"} {
		if _, ok := n.Engine.GetProcess(id); !ok {
			return false
		}
	}
	return true
}

// hasNamedAppProcesses reports whether the chain holds at least one app
// process with an HNS name (i.e. names SHOULD resolve).
func hasNamedAppProcesses(n *node.Node) bool {
	for _, pid := range n.Engine.Processes() {
		if p, ok := n.Engine.GetProcess(pid); ok &&
			p.ModuleFormat == types.ModuleFormatAppProcess && p.Name != "" {
			return true
		}
	}
	return false
}
