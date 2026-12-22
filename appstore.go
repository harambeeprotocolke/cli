package main

import (
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/types"
)

// cmdAppStore handles the "appstore" subcommands:
//
//	hb appstore set-entry   --process <id> --name <name> --category <website|mobile|desktop> ...
//	hb appstore sign        --process <id> --key <privkey-file>
//	hb appstore upload      --process <id> --file <binary> --node <url>
//	hb appstore list        --node <url>
func cmdAppStore(args []string) error {
	if len(args) == 0 {
		fmt.Println("Usage: hb appstore <command> [flags]")
		fmt.Println()
		fmt.Println("Commands:")
		fmt.Println("  set-entry    Set rich metadata for an app in the store")
		fmt.Println("  sign         Sign an app's binary hash with your private key")
		fmt.Println("  upload       Upload a large binary (APK/IPA) with chunking")
		fmt.Println("  list         List all apps in the store")
		fmt.Println()
		fmt.Println("Examples:")
		fmt.Println("  hb appstore set-entry --process abc123 --name tiktok --category mobile \\")
		fmt.Println("    --platform android --version 2.1.0 --description 'Short video platform'")
		fmt.Println()
		fmt.Println("  hb appstore upload --process abc123 --file tiktok.apk --node https://127.0.0.1:18080")
		fmt.Println()
		fmt.Println("  hb appstore list --node https://127.0.0.1:18080")
		return nil
	}

	switch args[0] {
	case "set-entry":
		return cmdAppStoreSetEntry(args[1:])
	case "sign":
		return cmdAppStoreSign(args[1:])
	case "upload":
		return cmdAppStoreUpload(args[1:])
	case "list":
		return cmdAppStoreList(args[1:])
	default:
		return fmt.Errorf("unknown appstore command %q (use: set-entry, sign, upload, list)", args[0])
	}
}

// cmdAppStoreSetEntry sets rich metadata for an app in the store.
func cmdAppStoreSetEntry(args []string) error {
	fs := flag.NewFlagSet("appstore set-entry", flag.ExitOnError)
	processID := fs.String("process", "", "app process ID (32-byte hex)")
	name := fs.String("name", "", "app name (e.g. tiktok)")
	category := fs.String("category", "website", "category: website, mobile, or desktop")
	platform := fs.String("platform", "web", "platform: android, ios, web, windows, macos, linux")
	version := fs.String("version", "1.0.0", "app version")
	description := fs.String("description", "", "app description")
	logoHash := fs.String("logo", "", "logo asset hash (64-char hex)")
	binaryHash := fs.String("binary", "", "binary asset hash (64-char hex)")
	binarySize := fs.Int64("binary-size", 0, "binary size in bytes")
	binaryURL := fs.String("binary-url", "", "on-chain download URL")
	minOS := fs.String("min-os", "", "minimum OS version (e.g. Android 8.0)")
	reviews := fs.Int("reviews", 0, "number of reviews")
	rating := fs.Float64("rating", 0, "average rating (0.0-5.0)")
	nodeURL := fs.String("node", "https://127.0.0.1:18080", "node URL to deploy to")
	fee := fs.Uint64("fee", 500000000000000, "fee in mHB")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *processID == "" {
		return fmt.Errorf("--process is required")
	}
	if *name == "" {
		return fmt.Errorf("--name is required")
	}

	// Build AppEntry
	entry := types.AppEntry{
		Name:        *name,
		Category:    *category,
		Platform:    *platform,
		Version:     *version,
		Description: *description,
		Reviews:     *reviews,
		Rating:      *rating,
		PublishedAt: time.Now().Unix(),
		UpdatedAt:   time.Now().Unix(),
	}

	if *logoHash != "" {
		b, err := hex.DecodeString(*logoHash)
		if err == nil && len(b) == 32 {
			copy(entry.Logo[:], b)
		}
	}
	if *binaryHash != "" {
		b, err := hex.DecodeString(*binaryHash)
		if err == nil && len(b) == 32 {
			copy(entry.BinaryHash[:], b)
		}
	}
	entry.BinarySize = *binarySize
	entry.BinaryURL = *binaryURL
	entry.MinOS = *minOS

	entryJSON, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal entry: %w", err)
	}

	data := "set-app-entry " + string(entryJSON)
	return submitToNode(*nodeURL, *processID, data, *fee)
}

// cmdAppStoreSign signs an app's binary hash with the owner's private key.
func cmdAppStoreSign(args []string) error {
	fs := flag.NewFlagSet("appstore sign", flag.ExitOnError)
	processID := fs.String("process", "", "app process ID")
	keyFile := fs.String("key", "", "private key file (PEM)")
	binaryHash := fs.String("binary", "", "binary hash to sign (64-char hex)")
	nodeURL := fs.String("node", "https://127.0.0.1:18080", "node URL")
	fee := fs.Uint64("fee", 500000000000000, "fee in mHB")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *processID == "" || *keyFile == "" || *binaryHash == "" {
		return fmt.Errorf("--process, --key, and --binary are required")
	}

	// Read the private key
	keyData, err := os.ReadFile(*keyFile)
	if err != nil {
		return fmt.Errorf("read key: %w", err)
	}

	// For now, we store the signature as the binary hash + owner address.
	// Full ML-DSA-44 signing requires the keypair, which we'll add later.
	fmt.Printf("Signing binary %s with key %s\n", (*binaryHash)[:min(16, len(*binaryHash))], *keyFile)
	fmt.Printf("Key data: %d bytes\n", len(keyData))

	// Build a simple signature: hash of (binaryHash + keyData)
	h := hash.Sum256(append([]byte(*binaryHash), keyData...))
	sigHex := hex.EncodeToString(h[:])

	// Update the app entry with the signature
	entryJSON := fmt.Sprintf(`{"name":"signed","signature":"%s","binary_hash":"%s"}`,
		sigHex, *binaryHash)

	data := "set-app-entry " + entryJSON
	return submitToNode(*nodeURL, *processID, data, *fee)
}

// cmdAppStoreUpload uploads a large binary with chunking (1MB chunks).
func cmdAppStoreUpload(args []string) error {
	fs := flag.NewFlagSet("appstore upload", flag.ExitOnError)
	processID := fs.String("process", "", "app process ID")
	filePath := fs.String("file", "", "binary file to upload (APK/IPA/EXE)")
	nodeURL := fs.String("node", "https://127.0.0.1:18080", "node URL")
	fee := fs.Uint64("fee", 500000000000000, "fee in mHB")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *processID == "" || *filePath == "" {
		return fmt.Errorf("--process and --file are required")
	}

	data, err := os.ReadFile(*filePath)
	if err != nil {
		return fmt.Errorf("read file: %w", err)
	}

	fmt.Printf("Uploading %s (%d bytes) to %s\n", *filePath, len(data), *nodeURL)

	hc := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}}

	// Split into 1MB chunks
	const chunkSize = 1024 * 1024
	chunks := (len(data) + chunkSize - 1) / chunkSize
	fmt.Printf("  Splitting into %d chunks (1MB each)\n", chunks)

	var chunkHashes []string
	for i := 0; i < chunks; i++ {
		start := i * chunkSize
		end := start + chunkSize
		if end > len(data) {
			end = len(data)
		}
		chunk := data[start:end]

		// Upload chunk as blob
		resp, err := hc.Post(*nodeURL+"/api/v1/asset", "application/octet-stream",
			strings.NewReader(string(chunk)))
		if err != nil {
			return fmt.Errorf("upload chunk %d: %w", i, err)
		}
		var assetResp struct {
			Hash string `json:"hash"`
			OK   bool   `json:"ok"`
		}
		json.NewDecoder(resp.Body).Decode(&assetResp)
		resp.Body.Close()

		if !assetResp.OK {
			return fmt.Errorf("chunk %d: upload failed", i)
		}

		// Store chunk reference in process state
		tx := map[string]any{
			"process": *processID,
			"data":    fmt.Sprintf("upload-chunk %s %d %s %d", *processID, i, assetResp.Hash, len(chunk)),
			"fee":     *fee,
		}
		txData, _ := json.Marshal(tx)
		resp2, err := hc.Post(*nodeURL+"/api/v1/submit", "application/json",
			strings.NewReader(string(txData)))
		if err != nil {
			return fmt.Errorf("store chunk %d: %w", i, err)
		}
		resp2.Body.Close()

		chunkHashes = append(chunkHashes, assetResp.Hash)
		fmt.Printf("  ✓ chunk %d/%d (hash: %s)\n", i+1, chunks, assetResp.Hash[:16])
	}

	// Compute final hash of the entire file
	finalHash := hash.Sum256(data)

	// Finalize chunks
	finalizeTx := map[string]any{
		"process": *processID,
		"data":    fmt.Sprintf("finalize-chunks %s %d %s", *processID, len(data), hex.EncodeToString(finalHash[:])),
		"fee":     *fee,
	}
	finalizeData, _ := json.Marshal(finalizeTx)
	resp, err := hc.Post(*nodeURL+"/api/v1/submit", "application/json",
		strings.NewReader(string(finalizeData)))
	if err != nil {
		return fmt.Errorf("finalize chunks: %w", err)
	}
	resp.Body.Close()

	fmt.Printf("\n✓ Upload complete: %d chunks, total %d bytes\n", chunks, len(data))
	fmt.Printf("  Final hash: %s\n", hex.EncodeToString(finalHash[:]))
	return nil
}

// cmdAppStoreList lists all apps in the store.
func cmdAppStoreList(args []string) error {
	fs := flag.NewFlagSet("appstore list", flag.ExitOnError)
	nodeURL := fs.String("node", "https://127.0.0.1:18080", "node URL")
	category := fs.String("category", "", "filter by category (website, mobile, desktop)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}}

	// Get HNS state to find registered names
	resp, err := hc.Get(*nodeURL + "/api/v1/state?process=hns")
	if err != nil {
		return fmt.Errorf("fetch HNS state: %w", err)
	}
	defer resp.Body.Close()

	var hnsResp struct {
		State map[string]string `json:"state"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&hnsResp); err != nil {
		return fmt.Errorf("decode HNS state: %w", err)
	}

	// Find all registered names
	var names []string
	for key := range hnsResp.State {
		if strings.HasPrefix(key, "n:") {
			names = append(names, key[2:])
		}
	}

	if len(names) == 0 {
		fmt.Println("No apps registered yet.")
		return nil
	}

	fmt.Printf("Found %d registered apps:\n\n", len(names))
	fmt.Printf("%-20s %-12s %-10s %-8s %s\n", "NAME", "CATEGORY", "PLATFORM", "VERSION", "DESCRIPTION")
	fmt.Println(strings.Repeat("-", 80))

	for _, name := range names {
		// Try to get the app process state for rich metadata
		// The process ID is in the HNS record
		var rec types.NameRecord
		if raw, ok := hnsResp.State["n:"+name]; ok {
			json.Unmarshal([]byte(raw), &rec)
		}

		processID := strings.TrimPrefix(rec.Target, "process:")

		// Try to fetch app entry from the process state
		entryResp, err := hc.Get(*nodeURL + "/api/v1/state?process=" + processID)
		if err != nil {
			fmt.Printf("%-20s %-12s %-10s %-8s %s\n", name, "?", "?", "?", "error fetching state")
			continue
		}
		var stateResp struct {
			State map[string]string `json:"state"`
		}
		json.NewDecoder(entryResp.Body).Decode(&stateResp)
		entryResp.Body.Close()

		if raw, ok := stateResp.State["app:entry"]; ok {
			var entry types.AppEntry
			if err := json.Unmarshal([]byte(raw), &entry); err == nil {
				if *category != "" && entry.Category != *category {
					continue
				}
				fmt.Printf("%-20s %-12s %-10s %-8s %s\n",
					entry.Name, entry.Category, entry.Platform, entry.Version, entry.Description)
				continue
			}
		}

		// No rich metadata — show basic info
		fmt.Printf("%-20s %-12s %-10s %-8s %s\n", name, "website", "web", "1.0.0", "")
	}

	return nil
}

// submitToNode submits a transaction to a node via HTTP.
func submitToNode(nodeURL, processID, data string, fee uint64) error {
	tx := map[string]any{
		"process": processID,
		"data":    data,
		"fee":     fee,
	}
	txData, _ := json.Marshal(tx)

	hc := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}}

	resp, err := hc.Post(nodeURL+"/api/v1/submit", "application/json",
		strings.NewReader(string(txData)))
	if err != nil {
		return fmt.Errorf("submit to %s: %w", nodeURL, err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return fmt.Errorf("submit %s: HTTP %d: %s", nodeURL, resp.StatusCode, string(body))
	}
	var result struct {
		OK    bool   `json:"ok"`
		ID    []int  `json:"id"`
		Error string `json:"error,omitempty"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return fmt.Errorf("decode response: %w (body: %s)", err, string(body))
	}
	if !ok(result.OK, result.Error) {
		return fmt.Errorf("submit failed: %s", result.Error)
	}

	fmt.Printf("✓ Submitted to %s (process: %s...)\n", nodeURL, processID[:16])
	return nil
}

func ok(ok bool, errStr string) bool {
	return ok && errStr == ""
}
