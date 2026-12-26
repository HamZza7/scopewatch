// Command asm-scopectl signs and verifies Ed25519 scope manifests and
// authorizes connections through the Scope Gate.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hamzza7/scopewatch/internal/ledger"
	"github.com/hamzza7/scopewatch/internal/scopegate"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return usage()
	}
	switch args[0] {
	case "keygen":
		return cmdKeygen(args[1:])
	case "sign":
		return cmdSign(args[1:])
	case "verify":
		return cmdVerify(args[1:])
	case "authorize":
		return cmdAuthorize(args[1:])
	case "help", "-h", "--help":
		return usage()
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func usage() error {
	fmt.Fprintln(os.Stderr, `asm-scopectl — ASM Scope Gate & manifest CLI

Commands:
  keygen     generate an Ed25519 signing key pair
  sign       canonicalize and sign a manifest payload
  verify     verify a signed manifest envelope
  authorize  run the Scope Gate for one connection request (optional ledger append)

Run 'asm-scopectl <command> -h' for flags.`)
	return errors.New("missing or invalid command")
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	keyID := fs.String("key-id", "dev1", "key identifier")
	outDir := fs.String("out-dir", "keys", "output directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*keyID) == "" || strings.ContainsAny(*keyID, `/\`) {
		return errors.New("invalid key-id")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*outDir, 0o750); err != nil {
		return err
	}
	keyPath := filepath.Join(*outDir, *keyID+".key")
	pubPath := filepath.Join(*outDir, *keyID+".pub")
	if _, err := os.Stat(keyPath); err == nil {
		return fmt.Errorf("refusing to overwrite existing key %s", keyPath)
	}
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(priv)+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(pubPath, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Printf("key_id=%s\nprivate=%s\npublic=%s\n", *keyID, keyPath, pubPath)
	return nil
}

func loadPrivateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s := strings.TrimSpace(string(raw))
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		switch len(b) {
		case ed25519.PrivateKeySize:
			return ed25519.PrivateKey(b), nil
		case ed25519.SeedSize:
			return ed25519.NewKeyFromSeed(b), nil
		}
	}
	if len(raw) == ed25519.PrivateKeySize {
		return ed25519.PrivateKey(raw), nil
	}
	if len(raw) == ed25519.SeedSize {
		return ed25519.NewKeyFromSeed(raw), nil
	}
	return nil, fmt.Errorf("invalid private key file %s", path)
}

func loadPublicKey(path string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s := strings.TrimSpace(string(raw))
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		b = raw
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid public key file %s", path)
	}
	return ed25519.PublicKey(b), nil
}

func loadPublicKeys(dir string) (scopegate.StaticKeyResolver, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := scopegate.StaticKeyResolver{}
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".pub") {
			continue
		}
		keyID := strings.TrimSuffix(ent.Name(), ".pub")
		pub, err := loadPublicKey(filepath.Join(dir, ent.Name()))
		if err != nil {
			return nil, err
		}
		out[keyID] = pub
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no *.pub keys found in %s", dir)
	}
	return out, nil
}

func cmdSign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	keyPath := fs.String("key", "", "Ed25519 private key file")
	keyID := fs.String("key-id", "", "key identifier (default: basename of key file)")
	inPath := fs.String("in", "", "manifest payload JSON file")
	outPath := fs.String("out", "", "output signed envelope (default stdout)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyPath == "" || *inPath == "" {
		return errors.New("sign requires --key and --in")
	}
	priv, err := loadPrivateKey(*keyPath)
	if err != nil {
		return err
	}
	kid := *keyID
	if kid == "" {
		kid = strings.TrimSuffix(filepath.Base(*keyPath), filepath.Ext(*keyPath))
	}
	payload, err := os.ReadFile(*inPath)
	if err != nil {
		return err
	}
	signed, err := scopegate.SignEnvelope(payload, kid, priv)
	if err != nil {
		return err
	}
	if *outPath == "" {
		_, err = os.Stdout.Write(signed)
		return err
	}
	return os.WriteFile(*outPath, signed, 0o640)
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	pubDir := fs.String("pubkeys", "", "directory containing <key_id>.pub files")
	inPath := fs.String("in", "", "signed manifest file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *pubDir == "" || *inPath == "" {
		return errors.New("verify requires --pubkeys and --in")
	}
	resolver, err := loadPublicKeys(*pubDir)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(*inPath)
	if err != nil {
		return err
	}
	vm, err := scopegate.VerifyEnvelope(raw, resolver, time.Now().UTC())
	if err != nil {
		return err
	}
	out := map[string]any{
		"valid":         true,
		"manifest_id":   vm.Manifest.ManifestID,
		"tenant_id":     vm.Manifest.TenantID,
		"manifest_hash": vm.ManifestHash,
		"key_id":        vm.KeyID,
		"sequence":      vm.Manifest.Sequence,
		"not_before":    vm.Manifest.NotBefore.UTC().Format(time.RFC3339),
		"expires_at":    vm.Manifest.ExpiresAt.UTC().Format(time.RFC3339),
		"scope": map[string]any{
			"domains": vm.Manifest.Scope.Domains,
			"cidrs":   vm.Manifest.Scope.CIDRs,
			"ports":   vm.Manifest.Scope.Ports,
			"schemes": vm.Manifest.Scope.Schemes,
		},
		"limits": vm.Manifest.Limits,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

func cmdAuthorize(args []string) error {
	fs := flag.NewFlagSet("authorize", flag.ContinueOnError)
	pubDir := fs.String("pubkeys", "", "directory containing <key_id>.pub files")
	manifestPath := fs.String("manifest", "", "signed manifest file")
	host := fs.String("host", "", "target hostname or IP literal")
	port := fs.Int("port", 443, "target TCP port")
	scheme := fs.String("scheme", "https", "target scheme")
	sessionID := fs.String("session", "", "optional session id for ledger")
	ledgerPath := fs.String("ledger", "", "audit ledger JSONL path (required: every decision is audited)")
	checkpointPath := fs.String("checkpoint", "", "optional ledger checkpoint path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *pubDir == "" || *manifestPath == "" || *host == "" || *ledgerPath == "" {
		return errors.New("authorize requires --pubkeys, --manifest, --host and --ledger")
	}
	resolver, err := loadPublicKeys(*pubDir)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(*manifestPath)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	vm, err := scopegate.VerifyEnvelope(raw, resolver, now)
	if err != nil {
		return err
	}
	// Open the ledger before the Gate: AuthorizeConnect records every allow
	// and deny synchronously and fails closed if the append cannot be fsynced.
	lw, err := ledger.Open(ledger.Options{
		Path:               *ledgerPath,
		CheckpointPath:     *checkpointPath,
		CheckpointInterval: 100,
	})
	if err != nil {
		return err
	}
	defer lw.Close()
	sink, err := scopegate.NewLedgerSink(lw, "asm-scopectl")
	if err != nil {
		return err
	}
	gate, err := scopegate.NewGate(vm, scopegate.GateOptions{
		Resolver: scopegate.NetResolver{},
		Now:      func() time.Time { return now },
		Audit:    sink,
	})
	if err != nil {
		return err
	}
	req := scopegate.ConnectRequest{
		Host:      *host,
		Port:      *port,
		Scheme:    *scheme,
		SessionID: *sessionID,
	}
	grant, err := gate.AuthorizeConnect(context.Background(), req)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(grant); err != nil {
		return err
	}
	return lw.Close()
}
