package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"text/tabwriter"
	"time"
)

// gatewayHTTPClient is the shared client for gateway API calls. The mesh
// serves HTTPS with self-signed dev certs, so verification is skipped — the
// same policy deploy-hub and the phone node's backbone client already use.
// Without this, every hb-cli gateway command failed against a dev mesh
// (x509: unknown authority) even though the node was healthy.
var gatewayHTTPClient = &http.Client{
	Timeout: 30 * time.Second,
	Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	},
}

// cmdGateway manages phone read gateways: register, heartbeat, topup, list,
// status, claim, report-usage. Usage:
//
//	hb-cli gateway topup  --url http://node:8080 --amount 1000000
//	hb-cli gateway list   --url http://node:8080
//	hb-cli gateway status --url http://node:8080 --address gw1
//	hb-cli gateway register --url http://node:8080 --address gw1 --gateway-url https://phone1.hb
//	hb-cli gateway heartbeat --url http://node:8080 --address gw1
//	hb-cli gateway claim --url http://node:8080 --address gw1
func cmdGateway(args []string) error {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: hb-cli gateway <topup|list|status|register|heartbeat|claim|report-usage>")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "Commands:")
		fmt.Fprintln(os.Stderr, "  topup          Add tokens to the Read Pool")
		fmt.Fprintln(os.Stderr, "  list           List all registered gateways with stats")
		fmt.Fprintln(os.Stderr, "  status         Get a gateway's registration record")
		fmt.Fprintln(os.Stderr, "  register       Register a new phone read gateway")
		fmt.Fprintln(os.Stderr, "  heartbeat      Prove a gateway is online")
		fmt.Fprintln(os.Stderr, "  claim          Claim accumulated rewards")
		fmt.Fprintln(os.Stderr, "  report-usage   Report data served by a gateway")
		return nil
	}

	switch args[0] {
	case "topup":
		return cmdGatewayTopup(args[1:])
	case "list":
		return cmdGatewayList(args[1:])
	case "status":
		return cmdGatewayStatus(args[1:])
	case "register":
		return cmdGatewayRegister(args[1:])
	case "heartbeat":
		return cmdGatewayHeartbeat(args[1:])
	case "claim":
		return cmdGatewayClaim(args[1:])
	case "report-usage":
		return cmdGatewayReportUsage(args[1:])
	default:
		return fmt.Errorf("unknown gateway command %q", args[0])
	}
}

func gatewayBaseURL(fs *flag.FlagSet) *string {
	return fs.String("url", "https://127.0.0.1:8080", "node HTTPS base URL")
}

// cmdGatewayTopup adds tokens to the Read Pool.
func cmdGatewayTopup(args []string) error {
	fs := flag.NewFlagSet("gateway topup", flag.ExitOnError)
	url := gatewayBaseURL(fs)
	amount := fs.Uint64("amount", 0, "amount in mHB to add to the pool")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *amount == 0 {
		return fmt.Errorf("--amount is required")
	}

	body, _ := json.Marshal(map[string]interface{}{"amount": *amount})
	resp, err := gatewayHTTPClient.Post(*url+"/api/v1/gateway/topup", "application/json", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("topup failed: %w", err)
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("topup failed (status %d): %s", resp.StatusCode, raw)
	}

	var result map[string]interface{}
	json.Unmarshal(raw, &result)
	fmt.Printf("pool topped up: +%d mHB → pool now %v\n", *amount, result["result"])
	return nil
}

// cmdGatewayList returns all gateways with pool and usage stats.
func cmdGatewayList(args []string) error {
	fs := flag.NewFlagSet("gateway list", flag.ExitOnError)
	url := gatewayBaseURL(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}

	resp, err := gatewayHTTPClient.Get(*url + "/api/v1/gateway/list")
	if err != nil {
		return fmt.Errorf("list failed: %w", err)
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("list failed (status %d): %s", resp.StatusCode, raw)
	}

	var list struct {
		Gateways []struct {
			Address        string `json:"address"`
			URL            string `json:"url"`
			Active         bool   `json:"active"`
			BytesServed    uint64 `json:"bytesServed"`
			RequestsServed uint64 `json:"requestsServed"`
			Rewards        uint64 `json:"rewards"`
			LastHeartbeat  int64  `json:"lastHeartbeat"`
		} `json:"gateways"`
		Count         int    `json:"count"`
		ActiveCount   int    `json:"activeCount"`
		Pool          uint64 `json:"pool"`
		TotalBytes    uint64 `json:"totalBytes"`
		TotalRequests uint64 `json:"totalRequests"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return fmt.Errorf("parse list: %w", err)
	}

	fmt.Printf("Read Pool: %d mHB\n", list.Pool)
	fmt.Printf("Gateways:  %d registered, %d active\n", list.Count, list.ActiveCount)
	fmt.Printf("Total:     %d bytes served, %d requests\n\n", list.TotalBytes, list.TotalRequests)

	if len(list.Gateways) == 0 {
		fmt.Println("  (no gateways registered)")
		return nil
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ADDRESS\tURL\tACTIVE\tBYTES\tREQUESTS\tREWARDS")
	for _, gw := range list.Gateways {
		active := "no"
		if gw.Active {
			active = "yes"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d\t%d\n",
			gw.Address, gw.URL, active, gw.BytesServed, gw.RequestsServed, gw.Rewards)
	}
	w.Flush()
	return nil
}

// cmdGatewayStatus returns a gateway's registration record.
func cmdGatewayStatus(args []string) error {
	fs := flag.NewFlagSet("gateway status", flag.ExitOnError)
	url := gatewayBaseURL(fs)
	address := fs.String("address", "", "gateway address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *address == "" {
		return fmt.Errorf("--address is required")
	}

	resp, err := gatewayHTTPClient.Get(fmt.Sprintf("%s/api/v1/gateway/status?address=%s", *url, *address))
	if err != nil {
		return fmt.Errorf("status failed: %w", err)
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status failed (status %d): %s", resp.StatusCode, raw)
	}

	var record struct {
		Address       string `json:"address"`
		URL           string `json:"url"`
		RegisteredAt  int64  `json:"registeredAt"`
		LastHeartbeat int64  `json:"lastHeartbeat"`
		Stake         uint64 `json:"stake"`
		Active        bool   `json:"active"`
	}
	json.Unmarshal(raw, &record)
	fmt.Printf("Gateway: %s\n", record.Address)
	fmt.Printf("  URL:           %s\n", record.URL)
	fmt.Printf("  Active:        %v\n", record.Active)
	fmt.Printf("  Registered At: %d\n", record.RegisteredAt)
	fmt.Printf("  Last Heartbeat:%d\n", record.LastHeartbeat)
	fmt.Printf("  Stake:         %d mHB\n", record.Stake)
	return nil
}

// cmdGatewayRegister registers a new phone read gateway.
func cmdGatewayRegister(args []string) error {
	fs := flag.NewFlagSet("gateway register", flag.ExitOnError)
	url := gatewayBaseURL(fs)
	address := fs.String("address", "", "gateway address")
	gatewayURL := fs.String("gateway-url", "", "gateway public URL")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *address == "" || *gatewayURL == "" {
		return fmt.Errorf("--address and --gateway-url are required")
	}

	body, _ := json.Marshal(map[string]string{"address": *address, "url": *gatewayURL})
	resp, err := gatewayHTTPClient.Post(*url+"/api/v1/gateway/register", "application/json", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("register failed: %w", err)
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("register failed (status %d): %s", resp.StatusCode, raw)
	}

	fmt.Printf("gateway %s registered at %s\n", *address, *gatewayURL)
	return nil
}

// cmdGatewayHeartbeat proves a gateway is online.
func cmdGatewayHeartbeat(args []string) error {
	fs := flag.NewFlagSet("gateway heartbeat", flag.ExitOnError)
	url := gatewayBaseURL(fs)
	address := fs.String("address", "", "gateway address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *address == "" {
		return fmt.Errorf("--address is required")
	}

	body, _ := json.Marshal(map[string]string{"address": *address})
	resp, err := gatewayHTTPClient.Post(*url+"/api/v1/gateway/heartbeat", "application/json", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("heartbeat failed: %w", err)
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("heartbeat failed (status %d): %s", resp.StatusCode, raw)
	}

	fmt.Printf("gateway %s heartbeat OK\n", *address)
	return nil
}

// cmdGatewayClaim claims accumulated rewards.
func cmdGatewayClaim(args []string) error {
	fs := flag.NewFlagSet("gateway claim", flag.ExitOnError)
	url := gatewayBaseURL(fs)
	address := fs.String("address", "", "gateway address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *address == "" {
		return fmt.Errorf("--address is required")
	}

	body, _ := json.Marshal(map[string]string{"address": *address})
	resp, err := gatewayHTTPClient.Post(*url+"/api/v1/gateway/claim", "application/json", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("claim failed: %w", err)
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("claim failed (status %d): %s", resp.StatusCode, raw)
	}

	var result map[string]interface{}
	json.Unmarshal(raw, &result)
	fmt.Printf("gateway %s claim: %v\n", *address, result["result"])
	return nil
}

// cmdGatewayReportUsage reports data served by a gateway.
func cmdGatewayReportUsage(args []string) error {
	fs := flag.NewFlagSet("gateway report-usage", flag.ExitOnError)
	url := gatewayBaseURL(fs)
	address := fs.String("address", "", "gateway address")
	bytesServed := fs.Uint64("bytes", 0, "bytes served")
	requestsServed := fs.Uint64("requests", 0, "requests served")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *address == "" {
		return fmt.Errorf("--address is required")
	}

	body, _ := json.Marshal(map[string]interface{}{
		"address":        *address,
		"bytesServed":    *bytesServed,
		"requestsServed": *requestsServed,
	})
	resp, err := gatewayHTTPClient.Post(*url+"/api/v1/gateway/report-usage", "application/json", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("report-usage failed: %w", err)
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("report-usage failed (status %d): %s", resp.StatusCode, raw)
	}

	fmt.Printf("gateway %s usage: %d bytes, %d requests\n", *address, *bytesServed, *requestsServed)
	return nil
}
