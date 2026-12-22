package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/harambeeprotocolke/core/crypto/keys"
)

// cmdWallet manages raw wallet key files (genesis allocation wallets: founder,
// dex, airdrop, treasury, ...). Keys live OUTSIDE the repo, mode 0600:
//
//	hb-cli wallet new --name dex          → generates ~/.harambee/wallets/dex.key
//	hb-cli wallet address --name dex      → prints the wallet's address
//	hb-cli wallet list                    → lists known wallets + addresses
func cmdWallet(args []string) error {
	if len(args) == 0 {
		fmt.Println("usage: hb-cli wallet <new|address|list> [--name <name>]")
		return nil
	}
	switch args[0] {
	case "new":
		return walletNew(args[1:])
	case "address":
		return walletAddress(args[1:])
	case "list":
		return walletList()
	default:
		return fmt.Errorf("unknown wallet subcommand %q (use new|address|list)", args[0])
	}
}

func walletDir() string {
	if d := os.Getenv("HB_WALLET_DIR"); d != "" {
		return d
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".harambee-wallets"
	}
	return filepath.Join(home, ".harambee", "wallets")
}

func walletNew(args []string) error {
	fs := flag.NewFlagSet("wallet new", flag.ExitOnError)
	name := fs.String("name", "", "wallet name (e.g. dex)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*name) == "" {
		return fmt.Errorf("--name is required")
	}
	dir := walletDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, *name+".key")
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("wallet %q already exists at %s (refusing to overwrite)", *name, path)
	}
	kp, err := keys.Generate(nil)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(hex.EncodeToString(kp.PrivateKeyBytes())), 0o600); err != nil {
		return err
	}
	fmt.Printf("wallet %s created\n  address: %s\n  key:     %s (mode 0600 — back it up; never commit it)\n", *name, keys.MustFormatAddress(kp.Address()), path)
	return nil
}

func walletAddress(args []string) error {
	fs := flag.NewFlagSet("wallet address", flag.ExitOnError)
	name := fs.String("name", "", "wallet name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" {
		return fmt.Errorf("--name is required")
	}
	path := filepath.Join(walletDir(), *name+".key")
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	priv, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return fmt.Errorf("wallet %s: bad key file: %w", *name, err)
	}
	kp, err := keys.FromPrivateKey(priv)
	if err != nil {
		return fmt.Errorf("wallet %s: %w", *name, err)
	}
	fmt.Println(keys.MustFormatAddress(kp.Address()))
	return nil
}

func walletList() error {
	dir := walletDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".key") {
			continue
		}
		name := strings.TrimSuffix(e.Name(), ".key")
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		priv, err := hex.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil {
			continue
		}
		kp, err := keys.FromPrivateKey(priv)
		if err != nil {
			continue
		}
		fmt.Printf("%-10s %s\n", name, keys.MustFormatAddress(kp.Address()))
	}
	return nil
}
