package pgstore

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/hamzza7/scopewatch/pkg/canonicaljson"
)

var (
	ErrGraphBudgetExceeded = errors.New("pgstore: graph budget exceeded")
	ErrGraphNodeNotFound   = errors.New("pgstore: graph node not found")
	ErrGraphEdgeConflict   = errors.New("pgstore: graph edge key already used by different endpoints")
	ErrInvalidGraphObject  = errors.New("pgstore: invalid graph object")
)

const (
	GraphName                = "asm_graph"
	DefaultMaxNodesPerTenant = 10000
	DefaultMaxEdgesPerTenant = 50000
	MaxGraphPropsBytes       = 64 << 10
)

// GraphNode is a tenant-scoped vertex in the AGE graph. Props is a canonical
// JSON object stored on the vertex as a string property.
type GraphNode struct {
	TenantID string          `json:"tenant_id"`
	Key      string          `json:"key"`
	Kind     string          `json:"kind"`
	Name     string          `json:"name"`
	Props    json.RawMessage `json:"props"`
}

// GraphEdge is a tenant-scoped directed relationship. Key is unique within a
// tenant and immutable in its endpoints once created.
type GraphEdge struct {
	TenantID string          `json:"tenant_id"`
	Key      string          `json:"key"`
	Kind     string          `json:"kind"`
	Src      string          `json:"src"`
	Dst      string          `json:"dst"`
	Props    json.RawMessage `json:"props"`
}

// GraphBudget reports configured limits and current usage for one tenant.
type GraphBudget struct {
	TenantID  string `json:"tenant_id"`
	MaxNodes  int    `json:"max_nodes"`
	MaxEdges  int    `json:"max_edges"`
	UsedNodes int    `json:"used_nodes"`
	UsedEdges int    `json:"used_edges"`
}

const (
	cypherUpsertNode = `
SELECT * FROM cypher('asm_graph', $$
  MERGE (n:ASMNode {tenant: $tenant, key: $key})
  SET n.kind = $kind, n.name = $name, n.props_json = $props
  RETURN n.tenant, n.key, n.kind, n.name, n.props_json
$$, $1::agtype) AS (tenant agtype, key agtype, kind agtype, name agtype, props_json agtype)`

	cypherNodeExists = `
SELECT * FROM cypher('asm_graph', $$
  MATCH (n:ASMNode {tenant: $tenant, key: $key})
  RETURN count(n)
$$, $1::agtype) AS (c agtype)`

	cypherCountNodes = `
SELECT * FROM cypher('asm_graph', $$
  MATCH (n:ASMNode {tenant: $tenant})
  RETURN count(n)
$$, $1::agtype) AS (c agtype)`

	cypherCountEdges = `
SELECT * FROM cypher('asm_graph', $$
  MATCH ()-[e:ASMEdge {tenant: $tenant}]->()
  RETURN count(e)
$$, $1::agtype) AS (c agtype)`

	cypherNodeEndpoints = `
SELECT * FROM cypher('asm_graph', $$
  MATCH (a:ASMNode {tenant: $tenant, key: $src}), (b:ASMNode {tenant: $tenant, key: $dst})
  RETURN count(a), count(b)
$$, $1::agtype) AS (a agtype, b agtype)`

	cypherFindEdge = `
SELECT * FROM cypher('asm_graph', $$
  MATCH (a:ASMNode {tenant: $tenant})-[e:ASMEdge {tenant: $tenant, key: $key}]->(b:ASMNode {tenant: $tenant})
  RETURN a.key, b.key
$$, $1::agtype) AS (src agtype, dst agtype)`

	cypherUpsertEdge = `
SELECT * FROM cypher('asm_graph', $$
  MATCH (a:ASMNode {tenant: $tenant, key: $src}), (b:ASMNode {tenant: $tenant, key: $dst})
  MERGE (a)-[e:ASMEdge {tenant: $tenant, key: $key}]->(b)
  SET e.kind = $kind, e.src = $src, e.dst = $dst, e.props_json = $props
  RETURN e.tenant, e.key, e.kind, e.src, e.dst, e.props_json
$$, $1::agtype) AS (tenant agtype, key agtype, kind agtype, src agtype, dst agtype, props_json agtype)`

	cypherListNodes = `
SELECT * FROM cypher('asm_graph', $$
  MATCH (n:ASMNode {tenant: $tenant})
  RETURN n.tenant, n.key, n.kind, n.name, n.props_json
$$, $1::agtype) AS (tenant agtype, key agtype, kind agtype, name agtype, props_json agtype)`

	cypherListEdges = `
SELECT * FROM cypher('asm_graph', $$
  MATCH (a:ASMNode {tenant: $tenant})-[e:ASMEdge {tenant: $tenant}]->(b:ASMNode {tenant: $tenant})
  RETURN e.tenant, e.key, e.kind, e.src, e.dst, e.props_json
$$, $1::agtype) AS (tenant agtype, key agtype, kind agtype, src agtype, dst agtype, props_json agtype)`
)

func agParam(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("pgstore: encode agtype parameter: %w", err)
	}
	return string(raw), nil
}

func agString(raw []byte) (string, error) {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", fmt.Errorf("pgstore: decode agtype string %q: %w", string(raw), err)
	}
	return s, nil
}

func agCount(raw []byte) (int, error) {
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return 0, errors.New("pgstore: empty agtype count")
	}
	if n, err := strconv.ParseInt(text, 10, 64); err == nil {
		if n < 0 {
			return 0, fmt.Errorf("pgstore: negative agtype count %q", text)
		}
		return int(n), nil
	}
	f, err := strconv.ParseFloat(text, 64)
	if err != nil {
		return 0, fmt.Errorf("pgstore: decode agtype count %q: %w", text, err)
	}
	if math.IsNaN(f) || math.IsInf(f, 0) || f != math.Trunc(f) || f < 0 {
		return 0, fmt.Errorf("pgstore: invalid agtype count %q", text)
	}
	return int(f), nil
}

func normalizeProps(raw json.RawMessage) (json.RawMessage, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return json.RawMessage(`{}`), nil
	}
	canon, err := canonicaljson.Canonicalize(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: props must be valid JSON: %v", ErrInvalidGraphObject, err)
	}
	if len(canon) == 0 || canon[0] != '{' {
		return nil, fmt.Errorf("%w: props must be a JSON object", ErrInvalidGraphObject)
	}
	if len(canon) > MaxGraphPropsBytes {
		return nil, fmt.Errorf("%w: props exceed %d bytes", ErrInvalidGraphObject, MaxGraphPropsBytes)
	}
	return json.RawMessage(canon), nil
}

func normalizeGraphNode(n GraphNode) (GraphNode, error) {
	n.TenantID = strings.TrimSpace(n.TenantID)
	n.Key = strings.TrimSpace(n.Key)
	n.Kind = strings.TrimSpace(n.Kind)
	n.Name = strings.TrimSpace(n.Name)
	if n.Name == "" {
		n.Name = n.Key
	}
	switch {
	case n.TenantID == "" || len(n.TenantID) > maxTenantIDLen:
		return n, fmt.Errorf("%w: tenant_id is required and must be <= %d bytes", ErrInvalidGraphObject, maxTenantIDLen)
	case n.Key == "" || len(n.Key) > maxAssetKeyLen:
		return n, fmt.Errorf("%w: key is required and must be <= %d bytes", ErrInvalidGraphObject, maxAssetKeyLen)
	case n.Kind == "" || len(n.Kind) > maxAssetTypeLen:
		return n, fmt.Errorf("%w: kind is required and must be <= %d bytes", ErrInvalidGraphObject, maxAssetTypeLen)
	case len(n.Name) > maxDisplayNameLen:
		return n, fmt.Errorf("%w: name must be <= %d bytes", ErrInvalidGraphObject, maxDisplayNameLen)
	}
	props, err := normalizeProps(n.Props)
	if err != nil {
		return n, err
	}
	n.Props = props
	return n, nil
}

func normalizeGraphEdge(e GraphEdge) (GraphEdge, error) {
	e.TenantID = strings.TrimSpace(e.TenantID)
	e.Key = strings.TrimSpace(e.Key)
	e.Kind = strings.TrimSpace(e.Kind)
	e.Src = strings.TrimSpace(e.Src)
	e.Dst = strings.TrimSpace(e.Dst)
	switch {
	case e.TenantID == "" || len(e.TenantID) > maxTenantIDLen:
		return e, fmt.Errorf("%w: tenant_id is required and must be <= %d bytes", ErrInvalidGraphObject, maxTenantIDLen)
	case e.Key == "" || len(e.Key) > maxAssetKeyLen:
		return e, fmt.Errorf("%w: key is required and must be <= %d bytes", ErrInvalidGraphObject, maxAssetKeyLen)
	case e.Kind == "" || len(e.Kind) > maxAssetTypeLen:
		return e, fmt.Errorf("%w: kind is required and must be <= %d bytes", ErrInvalidGraphObject, maxAssetTypeLen)
	case e.Src == "" || len(e.Src) > maxAssetKeyLen:
		return e, fmt.Errorf("%w: src is required and must be <= %d bytes", ErrInvalidGraphObject, maxAssetKeyLen)
	case e.Dst == "" || len(e.Dst) > maxAssetKeyLen:
		return e, fmt.Errorf("%w: dst is required and must be <= %d bytes", ErrInvalidGraphObject, maxAssetKeyLen)
	}
	props, err := normalizeProps(e.Props)
	if err != nil {
		return e, err
	}
	e.Props = props
	return e, nil
}

// withAgeTx opens a transaction whose session has AGE loaded and the catalog
// on the search path. LOAD is per-backend, so it must run on the same
// transaction/connection as the cypher() calls.
func (s *Store) withAgeTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	if s == nil || s.db == nil {
		return errors.New("pgstore: store is not open")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("pgstore: begin graph transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `LOAD 'age'`); err != nil {
		return fmt.Errorf("pgstore: load age: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `SET LOCAL search_path = ag_catalog, public`); err != nil {
		return fmt.Errorf("pgstore: set age search_path: %w", err)
	}
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("pgstore: commit graph transaction: %w", err)
	}
	return nil
}

type budgetRow struct {
	maxNodes int
	maxEdges int
}

func lockBudgetTx(ctx context.Context, tx *sql.Tx, tenant string) (budgetRow, error) {
	if _, err := tx.ExecContext(ctx, `
INSERT INTO public.graph_budgets (tenant_id, max_nodes, max_edges)
VALUES ($1, $2, $3)
ON CONFLICT (tenant_id) DO NOTHING`, tenant, DefaultMaxNodesPerTenant, DefaultMaxEdgesPerTenant); err != nil {
		return budgetRow{}, fmt.Errorf("pgstore: ensure graph budget: %w", err)
	}
	var b budgetRow
	if err := tx.QueryRowContext(ctx, `
SELECT max_nodes, max_edges FROM public.graph_budgets WHERE tenant_id = $1 FOR UPDATE`, tenant,
	).Scan(&b.maxNodes, &b.maxEdges); err != nil {
		return budgetRow{}, fmt.Errorf("pgstore: lock graph budget: %w", err)
	}
	return b, nil
}

func cypherCountTx(ctx context.Context, tx *sql.Tx, query, param string) (int, error) {
	var raw []byte
	if err := tx.QueryRowContext(ctx, query, param).Scan(&raw); err != nil {
		return 0, err
	}
	return agCount(raw)
}

func countNodesTx(ctx context.Context, tx *sql.Tx, tenant string) (int, error) {
	param, err := agParam(map[string]any{"tenant": tenant})
	if err != nil {
		return 0, err
	}
	n, err := cypherCountTx(ctx, tx, cypherCountNodes, param)
	if err != nil {
		return 0, fmt.Errorf("pgstore: count graph nodes: %w", err)
	}
	return n, nil
}

func countEdgesTx(ctx context.Context, tx *sql.Tx, tenant string) (int, error) {
	param, err := agParam(map[string]any{"tenant": tenant})
	if err != nil {
		return 0, err
	}
	n, err := cypherCountTx(ctx, tx, cypherCountEdges, param)
	if err != nil {
		return 0, fmt.Errorf("pgstore: count graph edges: %w", err)
	}
	return n, nil
}

func nodeExistsTx(ctx context.Context, tx *sql.Tx, tenant, key string) (bool, error) {
	param, err := agParam(map[string]any{"tenant": tenant, "key": key})
	if err != nil {
		return false, err
	}
	n, err := cypherCountTx(ctx, tx, cypherNodeExists, param)
	if err != nil {
		return false, fmt.Errorf("pgstore: check graph node: %w", err)
	}
	return n > 0, nil
}

// SetBudget configures per-tenant node/edge caps of the graph. Lowering a cap
// below current usage prevents new additions but never deletes existing data.
func (s *Store) SetBudget(ctx context.Context, tenantID string, maxNodes, maxEdges int) (*GraphBudget, error) {
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" || len(tenantID) > maxTenantIDLen {
		return nil, fmt.Errorf("%w: tenant_id is required", ErrInvalidGraphObject)
	}
	if maxNodes < 0 || maxEdges < 0 {
		return nil, fmt.Errorf("%w: graph budgets must be non-negative", ErrInvalidGraphObject)
	}
	var out *GraphBudget
	err := s.withAgeTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO public.graph_budgets (tenant_id, max_nodes, max_edges)
VALUES ($1, $2, $3)
ON CONFLICT (tenant_id) DO UPDATE
SET max_nodes = EXCLUDED.max_nodes, max_edges = EXCLUDED.max_edges, updated_at = now()`,
			tenantID, maxNodes, maxEdges); err != nil {
			return fmt.Errorf("pgstore: set graph budget: %w", err)
		}
		usedNodes, err := countNodesTx(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		usedEdges, err := countEdgesTx(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		out = &GraphBudget{TenantID: tenantID, MaxNodes: maxNodes, MaxEdges: maxEdges, UsedNodes: usedNodes, UsedEdges: usedEdges}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// GetBudget returns the tenant's configured budget and current usage.
func (s *Store) GetBudget(ctx context.Context, tenantID string) (*GraphBudget, error) {
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" || len(tenantID) > maxTenantIDLen {
		return nil, fmt.Errorf("%w: tenant_id is required", ErrInvalidGraphObject)
	}
	var out *GraphBudget
	err := s.withAgeTx(ctx, func(tx *sql.Tx) error {
		b, err := lockBudgetTx(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		usedNodes, err := countNodesTx(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		usedEdges, err := countEdgesTx(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		out = &GraphBudget{TenantID: tenantID, MaxNodes: b.maxNodes, MaxEdges: b.maxEdges, UsedNodes: usedNodes, UsedEdges: usedEdges}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// UpsertNode idempotently creates or updates one node. The per-tenant budget
// row is locked FOR UPDATE before the existence check and count so concurrent
// writers cannot exceed MaxNodes.
func (s *Store) UpsertNode(ctx context.Context, node GraphNode) (*GraphNode, error) {
	node, err := normalizeGraphNode(node)
	if err != nil {
		return nil, err
	}
	var out *GraphNode
	err = s.withAgeTx(ctx, func(tx *sql.Tx) error {
		budget, err := lockBudgetTx(ctx, tx, node.TenantID)
		if err != nil {
			return err
		}
		exists, err := nodeExistsTx(ctx, tx, node.TenantID, node.Key)
		if err != nil {
			return err
		}
		if !exists {
			used, err := countNodesTx(ctx, tx, node.TenantID)
			if err != nil {
				return err
			}
			if used >= budget.maxNodes {
				return fmt.Errorf("%w: tenant=%s node=%s used_nodes=%d max_nodes=%d",
					ErrGraphBudgetExceeded, node.TenantID, node.Key, used, budget.maxNodes)
			}
		}
		param, err := agParam(map[string]any{
			"tenant": node.TenantID,
			"key":    node.Key,
			"kind":   node.Kind,
			"name":   node.Name,
			"props":  string(node.Props),
		})
		if err != nil {
			return err
		}
		var tenantRaw, keyRaw, kindRaw, nameRaw, propsRaw []byte
		if err := tx.QueryRowContext(ctx, cypherUpsertNode, param).Scan(&tenantRaw, &keyRaw, &kindRaw, &nameRaw, &propsRaw); err != nil {
			return fmt.Errorf("pgstore: upsert graph node: %w", err)
		}
		stored, err := graphNodeFromAG(tenantRaw, keyRaw, kindRaw, nameRaw, propsRaw)
		if err != nil {
			return err
		}
		out = &stored
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrGraphBudgetExceeded) {
			s.metrics.GraphBudgetRejected("node")
		}
		return nil, err
	}
	return out, nil
}

func graphNodeFromAG(tenantRaw, keyRaw, kindRaw, nameRaw, propsRaw []byte) (GraphNode, error) {
	var n GraphNode
	var err error
	if n.TenantID, err = agString(tenantRaw); err != nil {
		return n, err
	}
	if n.Key, err = agString(keyRaw); err != nil {
		return n, err
	}
	if n.Kind, err = agString(kindRaw); err != nil {
		return n, err
	}
	if n.Name, err = agString(nameRaw); err != nil {
		return n, err
	}
	props, err := graphPropsFromAG(propsRaw)
	if err != nil {
		return n, err
	}
	n.Props = props
	return n, nil
}

func graphPropsFromAG(raw []byte) (json.RawMessage, error) {
	if len(bytes.TrimSpace(raw)) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return json.RawMessage(`{}`), nil
	}
	propsJSON, err := agString(raw)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(propsJSON) == "" {
		return json.RawMessage(`{}`), nil
	}
	return normalizeProps(json.RawMessage(propsJSON))
}

// UpsertEdge creates or updates one edge. Both endpoints must already exist.
// New edges consume edge budget; changing an existing edge key to different
// endpoints is rejected (ErrGraphEdgeConflict).
func (s *Store) UpsertEdge(ctx context.Context, edge GraphEdge) (*GraphEdge, error) {
	edge, err := normalizeGraphEdge(edge)
	if err != nil {
		return nil, err
	}
	var out *GraphEdge
	err = s.withAgeTx(ctx, func(tx *sql.Tx) error {
		budget, err := lockBudgetTx(ctx, tx, edge.TenantID)
		if err != nil {
			return err
		}

		findParam, err := agParam(map[string]any{"tenant": edge.TenantID, "key": edge.Key})
		if err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, cypherFindEdge, findParam)
		if err != nil {
			return fmt.Errorf("pgstore: find graph edge: %w", err)
		}
		edgeExists := false
		for rows.Next() {
			var srcRaw, dstRaw []byte
			if err := rows.Scan(&srcRaw, &dstRaw); err != nil {
				_ = rows.Close()
				return fmt.Errorf("pgstore: scan existing graph edge: %w", err)
			}
			src, err := agString(srcRaw)
			if err != nil {
				_ = rows.Close()
				return err
			}
			dst, err := agString(dstRaw)
			if err != nil {
				_ = rows.Close()
				return err
			}
			if src != edge.Src || dst != edge.Dst {
				_ = rows.Close()
				return fmt.Errorf("%w: key=%s existing=%s->%s requested=%s->%s",
					ErrGraphEdgeConflict, edge.Key, src, dst, edge.Src, edge.Dst)
			}
			edgeExists = true
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("pgstore: iterate existing graph edge: %w", err)
		}
		_ = rows.Close()

		if !edgeExists {
			endpointParam, err := agParam(map[string]any{
				"tenant": edge.TenantID,
				"src":    edge.Src,
				"dst":    edge.Dst,
			})
			if err != nil {
				return err
			}
			var srcCountRaw, dstCountRaw []byte
			if err := tx.QueryRowContext(ctx, cypherNodeEndpoints, endpointParam).Scan(&srcCountRaw, &dstCountRaw); err != nil {
				return fmt.Errorf("pgstore: check edge endpoints: %w", err)
			}
			srcCount, err := agCount(srcCountRaw)
			if err != nil {
				return err
			}
			dstCount, err := agCount(dstCountRaw)
			if err != nil {
				return err
			}
			if srcCount == 0 || dstCount == 0 {
				return fmt.Errorf("%w: tenant=%s src=%s dst=%s", ErrGraphNodeNotFound, edge.TenantID, edge.Src, edge.Dst)
			}
			used, err := countEdgesTx(ctx, tx, edge.TenantID)
			if err != nil {
				return err
			}
			if used >= budget.maxEdges {
				return fmt.Errorf("%w: tenant=%s edge=%s used_edges=%d max_edges=%d",
					ErrGraphBudgetExceeded, edge.TenantID, edge.Key, used, budget.maxEdges)
			}
		}

		param, err := agParam(map[string]any{
			"tenant": edge.TenantID,
			"key":    edge.Key,
			"kind":   edge.Kind,
			"src":    edge.Src,
			"dst":    edge.Dst,
			"props":  string(edge.Props),
		})
		if err != nil {
			return err
		}
		var tenantRaw, keyRaw, kindRaw, srcRaw, dstRaw, propsRaw []byte
		if err := tx.QueryRowContext(ctx, cypherUpsertEdge, param).Scan(&tenantRaw, &keyRaw, &kindRaw, &srcRaw, &dstRaw, &propsRaw); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("%w: tenant=%s src=%s dst=%s", ErrGraphNodeNotFound, edge.TenantID, edge.Src, edge.Dst)
			}
			return fmt.Errorf("pgstore: upsert graph edge: %w", err)
		}
		stored, err := graphEdgeFromAG(tenantRaw, keyRaw, kindRaw, srcRaw, dstRaw, propsRaw)
		if err != nil {
			return err
		}
		out = &stored
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrGraphBudgetExceeded) {
			s.metrics.GraphBudgetRejected("edge")
		}
		return nil, err
	}
	return out, nil
}

func graphEdgeFromAG(tenantRaw, keyRaw, kindRaw, srcRaw, dstRaw, propsRaw []byte) (GraphEdge, error) {
	var e GraphEdge
	var err error
	if e.TenantID, err = agString(tenantRaw); err != nil {
		return e, err
	}
	if e.Key, err = agString(keyRaw); err != nil {
		return e, err
	}
	if e.Kind, err = agString(kindRaw); err != nil {
		return e, err
	}
	if e.Src, err = agString(srcRaw); err != nil {
		return e, err
	}
	if e.Dst, err = agString(dstRaw); err != nil {
		return e, err
	}
	props, err := graphPropsFromAG(propsRaw)
	if err != nil {
		return e, err
	}
	e.Props = props
	return e, nil
}

// ListNodes returns all graph nodes for a tenant ordered by key.
func (s *Store) ListNodes(ctx context.Context, tenantID string) ([]GraphNode, error) {
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" || len(tenantID) > maxTenantIDLen {
		return nil, fmt.Errorf("%w: tenant_id is required", ErrInvalidGraphObject)
	}
	nodes := make([]GraphNode, 0)
	err := s.withAgeTx(ctx, func(tx *sql.Tx) error {
		param, err := agParam(map[string]any{"tenant": tenantID})
		if err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, cypherListNodes, param)
		if err != nil {
			return fmt.Errorf("pgstore: list graph nodes: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var tenantRaw, keyRaw, kindRaw, nameRaw, propsRaw []byte
			if err := rows.Scan(&tenantRaw, &keyRaw, &kindRaw, &nameRaw, &propsRaw); err != nil {
				return fmt.Errorf("pgstore: scan graph node: %w", err)
			}
			n, err := graphNodeFromAG(tenantRaw, keyRaw, kindRaw, nameRaw, propsRaw)
			if err != nil {
				return err
			}
			nodes = append(nodes, n)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("pgstore: iterate graph nodes: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Key < nodes[j].Key })
	return nodes, nil
}

// ListEdges returns all graph edges for a tenant ordered by key.
func (s *Store) ListEdges(ctx context.Context, tenantID string) ([]GraphEdge, error) {
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" || len(tenantID) > maxTenantIDLen {
		return nil, fmt.Errorf("%w: tenant_id is required", ErrInvalidGraphObject)
	}
	edges := make([]GraphEdge, 0)
	err := s.withAgeTx(ctx, func(tx *sql.Tx) error {
		param, err := agParam(map[string]any{"tenant": tenantID})
		if err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, cypherListEdges, param)
		if err != nil {
			return fmt.Errorf("pgstore: list graph edges: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var tenantRaw, keyRaw, kindRaw, srcRaw, dstRaw, propsRaw []byte
			if err := rows.Scan(&tenantRaw, &keyRaw, &kindRaw, &srcRaw, &dstRaw, &propsRaw); err != nil {
				return fmt.Errorf("pgstore: scan graph edge: %w", err)
			}
			e, err := graphEdgeFromAG(tenantRaw, keyRaw, kindRaw, srcRaw, dstRaw, propsRaw)
			if err != nil {
				return err
			}
			edges = append(edges, e)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("pgstore: iterate graph edges: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(edges, func(i, j int) bool { return edges[i].Key < edges[j].Key })
	return edges, nil
}
