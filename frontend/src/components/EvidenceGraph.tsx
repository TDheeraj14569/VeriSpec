import { useEffect, useMemo, useRef, useState } from 'react';
import cytoscape from 'cytoscape';
import { Maximize2, RefreshCw } from 'lucide-react';
import type { EvidenceNodeRecord, RelationshipRecord } from '../types';

interface EvidenceGraphProps {
  theme?: 'dark' | 'light';
  nodes: EvidenceNodeRecord[];
  relationships: RelationshipRecord[];
  classifications: Array<{ node_id: string; classification: string; authority_tier?: number }>;
  onValidateNode: (id: string) => void;
  onRefresh: () => void;
}

const DARK_CLASS_COLORS: Record<string, { bg: string; border: string; fg: string }> = {
  SUPPORTED: { bg: '#1D3D32', border: '#489770', fg: '#F4F2EC' },
  CONTRADICTED: { bg: '#3E201F', border: '#C95753', fg: '#F4F2EC' },
  STALE: { bg: '#3B2F1A', border: '#CA8E32', fg: '#F4F2EC' },
  INFERRED: { bg: '#262E2A', border: '#758E83', fg: '#F4F2EC' },
  UNVERIFIED: { bg: '#232825', border: '#6A736D', fg: '#C9CEC9' },
  INCONCLUSIVE: { bg: '#352B20', border: '#C97D48', fg: '#F4F2EC' },
};

const LIGHT_CLASS_COLORS: Record<string, { bg: string; border: string; fg: string }> = {
  SUPPORTED: { bg: '#DCEAE4', border: '#245B4B', fg: '#202522' },
  CONTRADICTED: { bg: '#F4DEDC', border: '#B63D39', fg: '#202522' },
  STALE: { bg: '#F3E8D3', border: '#A66A14', fg: '#202522' },
  INFERRED: { bg: '#E3E8E5', border: '#536960', fg: '#202522' },
  UNVERIFIED: { bg: '#ECE9DF', border: '#8A8579', fg: '#202522' },
  INCONCLUSIVE: { bg: '#EFE2D6', border: '#B05924', fg: '#202522' },
};

export function EvidenceGraph({
  theme = 'dark',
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

    const palette = theme === 'light' ? LIGHT_CLASS_COLORS : DARK_CLASS_COLORS;
    const edgeDefaultColor = theme === 'light' ? '#536960' : '#758E83';
    const edgeSupportColor = theme === 'light' ? '#245B4B' : '#489770';
    const edgeConflictColor = theme === 'light' ? '#B63D39' : '#C95753';
    const edgeTextBg = theme === 'light' ? '#F8F6F0' : '#141816';
    const edgeTextFg = theme === 'light' ? '#48504B' : '#C9CEC9';
    const selectedBorder = theme === 'light' ? '#245B4B' : '#F4F2EC';

    const visibleNodes = nodes.slice(0, 32);
    const visibleIds = new Set(visibleNodes.map((n) => n.id || n.node_id || ''));

    const elements: cytoscape.ElementDefinition[] = visibleNodes.map((node) => {
      const id = node.id || node.node_id || '';
      const cls = classMap.get(id)?.classification || node.classification || 'UNVERIFIED';
      const colors = palette[cls] || palette.UNVERIFIED;
      return {
        data: {
          id,
          label: `${node.node_type.slice(0, 4)} · ${(node.source || id).slice(0, 14)}`,
          classification: cls,
          bg: colors.bg,
          border: colors.border,
          fg: colors.fg,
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
                ? edgeConflictColor
                : rel.relationship_type === 'SUPPORTS' || rel.relationship_type === 'REFINES'
                  ? edgeSupportColor
                  : edgeDefaultColor,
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
            color: 'data(fg)',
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
            'border-color': selectedBorder,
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
            color: edgeTextFg,
            'text-background-color': edgeTextBg,
            'text-background-opacity': 0.9,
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
  }, [theme, nodes, relationships, classMap]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div className="graph-legend">
          <span className="pill ok"><span className="pill-dot" />Supported</span>
          <span className="pill bad"><span className="pill-dot" />Contradicted</span>
          <span className="pill warn"><span className="pill-dot" />Stale</span>
          <span className="pill muted"><span className="pill-dot" />Inferred</span>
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

export default EvidenceGraph;
