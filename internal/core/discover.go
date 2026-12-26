package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/hamzza7/scopewatch/internal/discover"
	"github.com/hamzza7/scopewatch/internal/outbox"
	"github.com/hamzza7/scopewatch/internal/pgstore"
	"github.com/hamzza7/scopewatch/internal/prober"
	"github.com/hamzza7/scopewatch/internal/scopegate"
)

const (
	assetTypeDiscoveredHost    = "discovered_host"
	findingKindAssetDiscovered = "asset_discovered"

	// activeDiscoveryConcurrency bounds how many DNS lookups an on-demand
	// brute-force discovery run issues in parallel. Kept modest: discovery
	// is a convenience, not a scan, and must never look like a DNS flood
	// against a target's own infrastructure.
	activeDiscoveryConcurrency = 8
)

type discoveredHostData struct {
	Hostname string   `json:"hostname"`
	Source   string   `json:"source"`
	IPs      []string `json:"ips,omitempty"`
}

// discoverPassiveAssets mines hostnames already present in a probe's own
// response body against the manifest's compiled scope, at zero extra
// network cost, and records any newly seen in-scope host as its own asset
// with a confirmed finding (so it surfaces through /v1/findings and alerts
// exactly like a snapshot change does). It is always best-effort: discovery
// mining a target's own response is a bonus, not the scan's purpose, so any
// failure here is logged and swallowed rather than failing the scan that
// produced pr.
func (s *Server) discoverPassiveAssets(ctx context.Context, scan *Scan, rt *manifestRuntime, pr *prober.ProbeResult) {
	if pr == nil || len(pr.Body) == 0 {
		return
	}
	scope := rt.gate.Scope()
	cands := discover.ExtractHostnames(pr.Body, scope)
	if len(cands) == 0 {
		return
	}
	manifest := rt.verified.Manifest
	for _, c := range cands {
		if _, err := s.recordDiscoveredHost(ctx, manifest, scan.ID, c); err != nil {
			s.log.Error("record discovered host failed", "scan_id", scan.ID, "hostname", c.Hostname, "error", err)
		}
	}
}

// recordDiscoveredHost upserts one discovered hostname as an asset and,
// only the first time this exact evidence is seen for it, inserts a
// confirmed finding and publishes it to the outbox. It reports whether this
// was the host's first-ever observation for this tenant. The snapshot
// content deliberately carries no timestamp, so repeated discovery of the
// same host with the same source/IPs across many scans deduplicates
// byte-for-byte instead of spamming a new finding every time. scanID may be
// empty (active, on-demand discovery is not tied to one scan).
func (s *Server) recordDiscoveredHost(ctx context.Context, manifest scopegate.Manifest, scanID string, c discover.Candidate) (bool, error) {
	data, err := json.Marshal(discoveredHostData{Hostname: c.Hostname, Source: c.Source, IPs: c.IPs})
	if err != nil {
		return false, fmt.Errorf("core: encode discovered host: %w", err)
	}
	isNew := false
	err = s.store.WithTx(ctx, func(tx *sql.Tx) error {
		rec, err := s.store.RecordSnapshotTx(ctx, tx, pgstore.SnapshotInput{
			TenantID:   manifest.TenantID,
			AssetType:  assetTypeDiscoveredHost,
			AssetKey:   c.Hostname,
			AssetName:  c.Hostname,
			Data:       data,
			ManifestID: manifest.ManifestID,
			ObservedAt: s.now().UTC(),
		})
		if err != nil {
			return err
		}
		if rec.Deduplicated {
			// Already known with this exact evidence; nothing new to report.
			return nil
		}
		isNew = true
		fid, err := randomID("find_")
		if err != nil {
			return err
		}
		evidence, err := json.Marshal(map[string]any{
			"hostname":    c.Hostname,
			"source":      c.Source,
			"ips":         c.IPs,
			"scan_id":     scanID,
			"manifest_id": manifest.ManifestID,
		})
		if err != nil {
			return fmt.Errorf("core: encode discovery evidence: %w", err)
		}
		f := &Finding{
			ID:        fid,
			ScanID:    scanID,
			TenantID:  manifest.TenantID,
			AssetID:   rec.AssetID,
			AssetType: assetTypeDiscoveredHost,
			AssetKey:  c.Hostname,
			Kind:      findingKindAssetDiscovered,
			Severity:  "medium",
			Title:     fmt.Sprintf("New in-scope host discovered: %s", c.Hostname),
			Summary:   fmt.Sprintf("%s was not previously known and was discovered via %s.", c.Hostname, c.Source),
			Evidence:  evidence,
			CreatedAt: s.now().UTC(),
		}
		if err := s.insertFindingTx(ctx, tx, f); err != nil {
			return err
		}
		payload, err := json.Marshal(findingEvent{
			FindingID:  f.ID,
			ScanID:     scanID,
			TenantID:   manifest.TenantID,
			ManifestID: manifest.ManifestID,
			AssetID:    f.AssetID,
			AssetType:  f.AssetType,
			AssetKey:   f.AssetKey,
			Kind:       f.Kind,
			Severity:   f.Severity,
			Title:      f.Title,
			CreatedAt:  f.CreatedAt,
		})
		if err != nil {
			return fmt.Errorf("core: encode finding event: %w", err)
		}
		_, err = outbox.EnqueueTx(ctx, tx, outbox.Event{Topic: TopicFindingCreated, TenantID: manifest.TenantID, Payload: payload})
		return err
	})
	if err != nil {
		return false, err
	}
	return isNew, nil
}

// discoveryResult is the response body of an on-demand active discovery run.
type discoveryResult struct {
	ManifestID  string               `json:"manifest_id"`
	TenantID    string               `json:"tenant_id"`
	Discovered  []discover.Candidate `json:"discovered"`
	ScansQueued []string             `json:"scans_queued,omitempty"`
}

// runActiveDiscovery brute-forces the manifest's own base domains with the
// built-in wordlist through the manifest's own (pinned, hard-deny-checked)
// resolver, records every newly discovered host exactly like the passive
// path, and - for a host genuinely new to this tenant - queues one ordinary
// scan against it so a researcher gets a real probe result to act on
// without a second manual step. Queuing always goes through the normal
// createScan path, so every scope/rate-limit protection applies to the new
// target exactly as it would to a manually submitted one.
func (s *Server) runActiveDiscovery(ctx context.Context, rt *manifestRuntime) (*discoveryResult, error) {
	manifest := rt.verified.Manifest
	scope := rt.gate.Scope()
	baseDomains := discover.BaseDomainsFromScope(manifest.Scope.Domains)
	res := &discoveryResult{ManifestID: manifest.ManifestID, TenantID: manifest.TenantID}
	if len(baseDomains) == 0 {
		return res, nil
	}
	cands, err := discover.BruteForceSubdomains(ctx, rt.resolver, scope, baseDomains, discover.DefaultWordlist, activeDiscoveryConcurrency)
	if err != nil {
		return nil, fmt.Errorf("core: brute force subdomains: %w", err)
	}
	res.Discovered = cands
	scheme, port, ok := firstAllowedSchemeAndPort(manifest.Scope)
	for _, c := range cands {
		isNew, err := s.recordDiscoveredHost(ctx, manifest, "", c)
		if err != nil {
			s.log.Error("record discovered host failed", "manifest_id", manifest.ManifestID, "hostname", c.Hostname, "error", err)
			continue
		}
		if !isNew || !ok {
			continue
		}
		target := ScanTarget{Scheme: scheme, Host: c.Hostname, Port: port, Path: "/", Method: "GET"}
		scan, err := s.createScan(ctx, manifest.TenantID, manifest.ManifestID, target, ScanOptions{})
		if err != nil {
			s.log.Error("queue scan for discovered host failed", "hostname", c.Hostname, "error", err)
			continue
		}
		res.ScansQueued = append(res.ScansQueued, scan.ID)
	}
	return res, nil
}

// firstAllowedSchemeAndPort picks a deterministic (scheme, port) pair to
// probe a freshly discovered host with, straight from the manifest's own
// signed scope rather than guessing a well-known combination - a manifest
// may legitimately allow only a single non-standard port, and that is the
// only port it is safe to ever connect on. It prefers https/443 when the
// manifest happens to allow both, since that is the common case, and
// otherwise falls back to the first scheme and first port the manifest
// lists. ok is false only when the manifest declares no scheme or no port
// at all (which scopegate.CompileScope already rejects), in which case the
// caller still records the discovery but queues no scan.
func firstAllowedSchemeAndPort(scope scopegate.Scope) (scheme string, port int, ok bool) {
	if len(scope.Schemes) == 0 || len(scope.Ports) == 0 {
		return "", 0, false
	}
	hasScheme := func(want string) bool {
		for _, s := range scope.Schemes {
			if strings.EqualFold(s, want) {
				return true
			}
		}
		return false
	}
	hasPort := func(want int) bool {
		for _, p := range scope.Ports {
			if p == want {
				return true
			}
		}
		return false
	}
	if hasScheme("https") && hasPort(443) {
		return "https", 443, true
	}
	return scope.Schemes[0], scope.Ports[0], true
}
