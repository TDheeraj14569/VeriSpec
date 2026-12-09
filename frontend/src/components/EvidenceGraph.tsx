import { useEffect, useMemo, useRef, useState } from 'react';
import cytoscape from 'cytoscape';
import { Maximize2, RefreshCw } from 'lucide-react';
import type { EvidenceNodeRecord, RelationshipRecord } from '../types';

interface EvidenceGraphProps {
  nodes: EvidenceNodeRecord[];
  relationships: RelationshipRecord[];
  classifications: Array<{ node_id: string; classification: string; authority_tier?: number }>;
  onValidateNode: (id: string) => void;
  onRefresh: () => void;
}

const CLASS_COLORS: Record<string, { bg: string; border: string }> = {
  SUPPORTED: { bg: '#153a24', border: '#3fb950' },
  CONTRADICTED: { bg: '#451818', border: '#f85149' },
  STALE: { bg: '#412f11', border: '#d29922' },
  INFERRED: { bg: '#2c1e4a', border: '#8b5cf6' },
  UNVERIFIED: { bg: '#1c212b', border: '#64748b' },
  INCONCLUSIVE: { bg: '#2b2416', border: '#f78166' },
};

export function EvidenceGraph({
  nodes,
  relationships,
  classifications,
  onValidateNode,
  onRefresh,
}: EvidenceGraphProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const cyRef = useRef<cytoscape.Core | null>(null);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  const classMap = useMemo(() => {
    const map = new Map<string, { classification: string; authority_tier?: number }>();
    for (const c of classifications) {
      map.set(c.node_id, { classification: c.classification, authority_tier: c.authority_tier });
    }
    return map;
  }, [classifications]);

  const selectedNode = useMemo(
    () => nodes.find((n) => (n.id || n.node_id) === selectedNodeId) ?? null,
    [nodes, selectedNodeId],
  );

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const visibleNodes = nodes.slice(0, 32);
    const visibleIds = new Set(visibleNodes.map((n) => n.id || n.node_id || ''));

    const elements: cytoscape.ElementDefinition[] = visibleNodes.map((node) => {
      const id = node.id || node.node_id || '';
      const cls = classMap.get(id)?.classification || node.classification || 'UNVERIFIED';
      const colors = CLASS_COLORS[cls] || CLASS_COLORS.UNVERIFIED;
      return {
        data: {
          id,
          label: `${node.node_type.slice(0, 4)} · ${(node.source || id).slice(0, 14)}`,
          classification: cls,
          bg: colors.bg,
          border: colors.border,
        },
      };
    });

    for (const rel of relationships) {
      if (visibleIds.has(rel.source_node) && visibleIds.has(rel.target_node)) {
        elements.push({
          data: {
            id: rel.id || rel.relationship_id || `${rel.source_node}-${rel.target_node}`,
            source: rel.source_node,
            target: rel.target_node,
            label: rel.relationship_type,
            color:
              rel.relationship_type === 'CONTRADICTS' || rel.relationship_type === 'INVALIDATES'
                ? '#f85149'
                : rel.relationship_type === 'SUPPORTS' || rel.relationship_type === 'REFINES'
                  ? '#3fb950'
                  : '#58a6ff',
          },
        });
      }
    }

    if (cyRef.current) {
      cyRef.current.destroy();
    }

    const cy = cytoscape({
      container: el,
      elements,
      style: [
        {
          selector: 'node',
          style: {
            'background-color': 'data(bg)',
            'border-color': 'data(border)',
            'border-width': 2,
            label: 'data(label)',
            color: '#ededed',
            'font-size': '10px',
            'text-valign': 'center',
            'text-halign': 'center',
            shape: 'round-rectangle',
            width: '124px',
            height: '32px',
            'text-wrap': 'ellipsis',
            'text-max-width': '114px',
          },
        },
        {
          selector: 'node:selected',
          style: {
            'border-width': 3,
            'border-color': '#58a6ff',
          },
        },
        {
          selector: 'edge',
          style: {
            width: 1.7,
            'line-color': 'data(color)',
            'target-arrow-color': 'data(color)',
            'target-arrow-shape': 'triangle',
            'curve-style': 'bezier',
            label: 'data(label)',
            'font-size': '8px',
            color: '#a1a1aa',
            'text-background-color': '#0d1117',
            'text-background-opacity': 0.85,
            'text-background-padding': '2px',
          },
        },
      ],
      layout: {
        name: elements.length > 0 ? 'breadthfirst' : 'grid',
        directed: true,
        padding: 16,
        spacingFactor: 1.2,
      },
    });

    cy.on('tap', 'node', (evt) => {
      setSelectedNodeId(evt.target.id());
    });
    cy.on('tap', (evt) => {
      if (evt.target === cy) setSelectedNodeId(null);
    });
    cyRef.current = cy;

    return () => {
      cy.destroy();
      cyRef.current = null;
    };
  }, [nodes, relationships, classMap]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div className="graph-legend">
          <span className="pill ok"><span className="pill-dot" />Supported</span>
          <span className="pill bad"><span className="pill-dot" />Contradicted</span>
          <span className="pill warn"><span className="pill-dot" />Stale</span>
          <span className="pill violet"><span className="pill-dot" />Inferred</span>
        </div>
        <div style={{ display: 'flex', gap: 4 }}>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => cyRef.current?.fit(undefined, 18)}
            title="Fit provenance graph"
          >
            <Maximize2 size={12} />
          </button>
          <button type="button" className="btn btn-sm" onClick={onRefresh} title="Refresh graph">
            <RefreshCw size={12} />
          </button>
        </div>
      </div>

      <div ref={containerRef} className="graph-box" aria-label="OracleTrust Provenance Graph" />

      {nodes.length === 0 && (
        <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
          No evidence nodes recorded yet. Add requirements, docs, bug reports, or test assertions to build the graph.
        </div>
      )}

      {selectedNode && (
        <div className="card">
          <div className="card-head">
            <span>{selectedNode.node_type} · {selectedNode.source}</span>
            <span className={`pill ${selectedNode.validation_state === 'VALIDATED' ? 'ok' : 'warn'}`}>
              {selectedNode.validation_state}
            </span>
          </div>
          <div className="card-body">
            <div style={{ fontSize: 11, color: 'var(--text-primary)' }}>{selectedNode.content}</div>
            <div className="kv-line">
              <span className="kv-key">Classification</span>
              <span className="kv-val mono">
                {classMap.get(selectedNode.node_id || selectedNode.id)?.classification || selectedNode.classification || 'UNVERIFIED'}
              </span>
            </div>
            <div className="kv-line">
              <span className="kv-key">Origin / SHA-256</span>
              <span className="kv-val mono">
                {selectedNode.origin} · {(selectedNode.content_hash || '').slice(0, 12)}
              </span>
            </div>
            {selectedNode.validation_state !== 'VALIDATED' && (
              <button
                type="button"
                className="btn btn-sm btn-primary"
                onClick={() => onValidateNode(selectedNode.node_id || selectedNode.id)}
              >
                Approve &amp; Validate Node
              </button>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
