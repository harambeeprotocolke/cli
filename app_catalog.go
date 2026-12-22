package main

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"

	"github.com/harambeeprotocolke/core/node"
	"github.com/harambeeprotocolke/core/types"
)

// appRegistryProcessID is the LEGACY app registry process, read by meshes
// founded before apps moved behind hns names. New deployments never write
// it: an app's manifest lives in its own process and its hns name record
// points at that process.
const appRegistryProcessID = "apps"

// hnsProcessID is the core name registry: the source of truth for which
// apps exist and which process serves each one.
const hnsProcessID = "hns"

// MountAppCatalog registers GET /api/v1/apps on the node's HTTP surface:
// a live catalog of every app deployed in the mesh, with PWA capability
// derived from each app's own manifest (Assets present = installable).
// This is the single source of truth the playstore UI merges with its
// curated metadata — no more hardcoded lists drifting from what the mesh
// actually serves.
//
// The catalog follows the same fold as the read path: hns name records
// pointing at app processes are authoritative, and the legacy `apps`
// registry is read too so pre-fold deployments still appear.
//
// Response shape:
//
//	{ "apps": [ { "name": "dex", "version": "2",
//	              "routes": 23, "assets": 20, "installable": true,
//	              "manifest_url": "/apps/dex/manifest.json" }, … ] }
func MountAppCatalog(n *node.Node) {
	n.RegisterHandler("/api/v1/apps", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "GET only", http.StatusMethodNotAllowed)
			return
		}
		type catalogEntry struct {
			Name        string `json:"name"`
			Version     string `json:"version"`
			Routes      int    `json:"routes"`
			Assets      int    `json:"assets"`
			Installable bool   `json:"installable"`
			ManifestURL string `json:"manifest_url"`
		}
		out := []catalogEntry{}
		seen := map[string]bool{}
		add := func(m *types.AppManifest) {
			if m == nil || m.Name == "" || seen[m.Name] {
				return
			}
			seen[m.Name] = true
			out = append(out, catalogEntry{
				Name:        m.Name,
				Version:     m.Version,
				Routes:      len(m.Routes),
				Assets:      len(m.Assets),
				Installable: len(m.Assets) > 0,
				ManifestURL: "/apps/" + m.Name + "/manifest.json",
			})
		}

		// Canonical: every hns record whose target is an app process.
		if st, ok := n.State(hnsProcessID); ok {
			keys := make([]string, 0, len(st))
			for k := range st {
				if strings.HasPrefix(k, "n:") {
					keys = append(keys, k)
				}
			}
			sort.Strings(keys) // deterministic when two names share a process
			for _, k := range keys {
				var rec types.NameRecord
				if err := json.Unmarshal(st[k], &rec); err != nil {
					continue
				}
				pid, ok := strings.CutPrefix(rec.Target, "process:")
				if !ok {
					continue
				}
				if p, ok := n.GetProcess(pid); !ok || p.ModuleFormat != types.ModuleFormatAppProcess {
					continue // name points at a function process, not an app
				}
				add(appProcessManifest(n, pid))
			}
		}

		// Legacy: manifests keyed a:<name> in the old registry process.
		if st, ok := n.State(appRegistryProcessID); ok {
			for k, raw := range st {
				if !strings.HasPrefix(k, "a:") || strings.Contains(k, "@") {
					continue // skip versioned records (a:<name>@<ver>)
				}
				var m types.AppManifest
				if err := json.Unmarshal(raw, &m); err != nil {
					continue
				}
				add(&m)
			}
		}

		sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
		writeAPIJSON(w, map[string]any{"apps": out})
	})
}

// appProcessManifest returns the manifest an app process holds under its
// `manifest` key (written by `deploy-manifest`). Nil when the process has no
// manifest or this node does not replicate it — the catalog is a best-effort
// local view, not an authoritative chain read.
func appProcessManifest(n *node.Node, pid string) *types.AppManifest {
	st, ok := n.State(pid)
	if !ok {
		return nil
	}
	raw, ok := st["manifest"]
	if !ok {
		return nil
	}
	var m types.AppManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil
	}
	return &m
}
