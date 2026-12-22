package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
)

// httpClient is the CLI's HTTP client that accepts self-signed certs.
// Node-to-node gossip uses self-signed certs by default, so the CLI
// must accept them for local dev and testing.
var httpClient = &http.Client{
	Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	},
}

// cmdShutdown triggers a graceful shutdown on a running node.
// It sends POST /shutdown which transfers the mempool to secondaries
// before stopping. Usage:
//
//	hb-cli shutdown --url http://localhost:8080
func cmdShutdown(args []string) error {
	fs := flag.NewFlagSet("shutdown", flag.ExitOnError)
	url := fs.String("url", "https://127.0.0.1:8080", "node HTTPS address")
	if err := fs.Parse(args); err != nil {
		return err
	}

	fmt.Printf("sending graceful shutdown to %s...\n", *url)

	req, _ := http.NewRequest("POST", *url+"/shutdown", nil)
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("shutdown request failed: %w\n\n"+
			"Make sure the node is running. If the node is on a remote machine, "+
			"use: hb-cli shutdown --url https://<node-address>", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("shutdown failed (status %d): %s", resp.StatusCode, string(body))
	}

	var result struct {
		Status  string `json:"status"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}

	fmt.Printf("✅ %s: %s\n", result.Status, result.Message)
	fmt.Println("Node is shutting down. Mempool has been transferred to secondaries.")
	return nil
}

// cmdTxStatus checks whether a transaction has been committed on a node.
// The sender polls this to confirm execution before considering the tx final.
// If the tx is "pending", the sender should retry on another mother.
// Usage:
//
//	hb-cli tx-status --url http://localhost:8080 --id <msgID>
func cmdTxStatus(args []string) error {
	fs := flag.NewFlagSet("tx-status", flag.ExitOnError)
	url := fs.String("url", "https://127.0.0.1:8080", "node HTTPS address")
	msgID := fs.String("id", "", "transaction message ID (hex)")
	processID := fs.String("process", "", "process ID (optional)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *msgID == "" {
		return fmt.Errorf("--id is required (the transaction's message ID in hex)")
	}

	reqURL := fmt.Sprintf("%s/tx/status?id=%s", *url, *msgID)
	if *processID != "" {
		reqURL += "&process=" + *processID
	}

	req, _ := http.NewRequest("GET", reqURL, nil)
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("tx status request failed: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("tx status failed (status %d): %s", resp.StatusCode, string(body))
	}

	var result struct {
		MsgID     string `json:"msg_id"`
		Status    string `json:"status"`
		Committed bool   `json:"committed"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}

	if result.Committed {
		fmt.Printf("✅ TX %s: COMMITTED\n", result.MsgID[:16]+"...")
	} else {
		fmt.Printf("⏳ TX %s: PENDING\n", result.MsgID[:16]+"...")
		fmt.Println("\nThe transaction has NOT been executed yet on this node.")
		fmt.Println("Possible reasons:")
		fmt.Println("  1. The primary mother is down — retry on another mother")
		fmt.Println("  2. The tx is still in the mempool queue — wait and retry")
		fmt.Println("  3. The tx was submitted to a non-mother node — submit to the primary mother")
		fmt.Println("\nTo retry on another mother:")
		fmt.Printf("  hb-cli tx-status --url <other-mother-url> --id %s\n", *msgID)
	}

	// Also dump the full JSON for programmatic use.
	var raw map[string]interface{}
	json.Unmarshal(body, &raw)
	pretty, _ := json.MarshalIndent(raw, "", "  ")
	fmt.Printf("\nFull response:\n%s\n", string(pretty))

	return nil
}

// cmdSubmitTx submits a transaction to a specific node and returns the message ID.
// This is the recommended way to submit txs — always submit to the PRIMARY mother,
// then poll tx-status to confirm. Usage:
//
//	hb-cli submit-tx --url http://localhost:8080 --process payments --data "set greeting=Hello"
func cmdSubmitTx(args []string) error {
	fs := flag.NewFlagSet("submit-tx", flag.ExitOnError)
	url := fs.String("url", "https://127.0.0.1:8080", "node HTTPS address")
	processID := fs.String("process", "", "target process ID")
	data := fs.String("data", "", "message data (KV format: 'set key=value')")
	fee := fs.Uint64("fee", 1_000_000_000_000_000, "transaction fee (in mHB)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *processID == "" || *data == "" {
		return fmt.Errorf("--process and --data are required")
	}

	payload := map[string]interface{}{
		"process": *processID,
		"data":    *data,
		"fee":     *fee,
	}
	body, _ := json.Marshal(payload)

	req, _ := http.NewRequest("POST", *url+"/api/v1/submit", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("submit failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("submit failed (status %d): %s", resp.StatusCode, string(respBody))
	}

	var result struct {
		MsgID string `json:"msg_id"`
	}
	if err := json.Unmarshal(respBody, &result); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}

	fmt.Printf("✅ TX submitted: %s\n", result.MsgID)
	fmt.Printf("   Process: %s\n", *processID)
	fmt.Printf("   Fee: %d mHB\n", *fee)
	fmt.Println("\nTo confirm execution:")
	fmt.Printf("  hb-cli tx-status --url %s --id %s\n", *url, result.MsgID)
	return nil
}
