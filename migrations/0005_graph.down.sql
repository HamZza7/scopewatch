-- 0005_graph.down.sql
LOAD 'age';
SET search_path = ag_catalog, public;

DO $drop_graph$
BEGIN
    IF EXISTS (SELECT 1 FROM ag_catalog.ag_graph WHERE name = 'asm_graph') THEN
        PERFORM ag_catalog.drop_graph('asm_graph', true);
    END IF;
END
$drop_graph$;

DROP TABLE IF EXISTS graph_budgets;
