// Command asm-ledger-verify strictly verifies an ASM audit ledger JSONL file.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/hamzza7/scopewatch/internal/ledger"
)

func main() {
	path := flag.String("path", "", "path to audit ledger JSONL")
	flag.Parse()
	if *path == "" {
		fmt.Fprintln(os.Stderr, "usage: asm-ledger-verify --path <ledger.jsonl>")
		os.Exit(2)
	}
	res, err := ledger.VerifyFile(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAILED:", err)
		os.Exit(1)
	}
	out := map[string]any{
		"verified":  true,
		"entries":   res.Entries,
		"last_seq":  res.LastSeq,
		"last_hash": res.LastHash,
		"ledger_id": res.LedgerID,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
