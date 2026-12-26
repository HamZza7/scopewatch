-- 0005_graph.up.sql
-- Apache AGE property graph for asset relationships and per-tenant budgets.
-- The graph is created through AGE's own catalog so the migration is safe to
-- re-run. Budget rows are locked FOR UPDATE before every graph mutation.

CREATE EXTENSION IF NOT EXISTS age;

LOAD 'age';
SET search_path = ag_catalog, public;

DO $create_graph$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM ag_catalog.ag_graph WHERE name = 'asm_graph') THEN
        PERFORM ag_catalog.create_graph('asm_graph');
    END IF;
END
$create_graph$;

CREATE TABLE IF NOT EXISTS public.graph_budgets (
    tenant_id   TEXT PRIMARY KEY CHECK (tenant_id <> ''),
    max_nodes   INTEGER NOT NULL CHECK (max_nodes >= 0),
    max_edges   INTEGER NOT NULL CHECK (max_edges >= 0),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

RESET search_path;
