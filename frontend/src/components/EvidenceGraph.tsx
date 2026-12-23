import { useEffect, useMemo, useRef, useState } from 'react';
import cytoscape from 'cytoscape';
import { Maximize2, RefreshCw } from 'lucide-react';
import type { EvidenceNodeRecord, RelationshipRecord } from '../types';

interface EvidenceGraphProps {
  theme?: 'dark' | 'light';
  nodes: EvidenceNodeRecord[];
  relationships: RelationshipRecord[];
  classifications: Array<{ node_id: string; classification: string; authority_tier?: number }>;
  contradictions?: Array<{ source_node?: string; target_node?: string; node_a?: string; node_b?: string; kind?: string; relationship_type?: string }>;
  onValidateNode: (id: string) => void;
  onRefresh: () => void;
}

const DARK_CLASS_COLORS: Record<string, { bg: string; border: string; fg: string }> = {
  SUPPORTED: { bg: '#0f2d1d', border: '#3fb950', fg: '#ededed' },
  CONTRADICTED: { bg: '#381518', border: '#f85149', fg: '#ededed' },
  STALE: { bg: '#2f230e', border: '#d29922', fg: '#ededed' },
  INFERRED: { bg: '#21163b', border: '#8b5cf6', fg: '#ededed' },
  UNVERIFIED: { bg: '#112238', border: '#58a6ff', fg: '#ededed' },
  INCONCLUSIVE: { bg: '#331d15', border: '#f78166', fg: '#ededed' },
};

const LIGHT_CLASS_COLORS: Record<string, { bg: string; border: string; fg: string }> = {
  SUPPORTED: { bg: '#dcfce7', border: '#16a34a', fg: '#0f172a' },
  CONTRADICTED: { bg: '#fee2e2', border: '#dc2626', fg: '#0f172a' },
  STALE: { bg: '#fef3c7', border: '#d97706', fg: '#0f172a' },
  INFERRED: { bg: '#ede9fe', border: '#7c3aed', fg: '#0f172a' },
  UNVERIFIED: { bg: '#dbeafe', border: '#2563eb', fg: '#0f172a' },
  INCONCLUSIVE: { bg: '#ffedd5', border: '#ea580c', fg: '#0f172a' },
};

export function buildGraphElements(
  nodes: EvidenceNodeRecord[],
  relationships: RelationshipRecord[],
  contradictions: Array<{ source_node?: string; target_node?: string; node_a?: string; node_b?: string; kind?: string; relationship_type?: string }>,
  classMap: Map<string, { classification: string; authority_tier?: number }>,
  theme: 'dark' | 'light',
): cytoscape.ElementDefinition[] {
  const palette = theme === 'light' ? LIGHT_CLASS_COLORS : DARK_CLASS_COLORS;
  const edgeDefaultColor = theme === 'light' ? '#64748b' : '#8b5cf6';
  const edgeSupportColor = theme === 'light' ? '#16a34a' : '#3fb950';
  const edgeConflictColor = theme === 'light' ? '#dc2626' : '#f85149';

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

  const typedEdgeKeys = new Set<string>();
  for (const rel of relationships) {
    if (visibleIds.has(rel.source_node) && visibleIds.has(rel.target_node)) {
      typedEdgeKeys.add(`${rel.source_node}->${rel.target_node}:${rel.relationship_type}`);
      elements.push({
        data: {
          id: rel.id || rel.relationship_id || `${rel.source_node}-${rel.target_node}-${rel.relationship_type}`,
          source: rel.source_node,
          target: rel.target_node,
          label: rel.relationship_type,
          color:
            rel.relationship_type === 'CONTRADICTS' || rel.relationship_type === 'INVALIDATES'
              ? edgeConflictColor
              : rel.relationship_type === 'SUPPORTS' || rel.relationship_type === 'REFINES'
                ? edgeSupportColor
                : edgeDefaultColor,
          lineStyle: 'solid',
        },
      });
    }
  }
  for (const [idx, c] of (contradictions || []).entries()) {
    const a = c.source_node || c.node_a || '';
    const b = c.target_node || c.node_b || '';
    if (
      a &&
      b &&
      visibleIds.has(a) &&
      visibleIds.has(b) &&
      !typedEdgeKeys.has(`${a}->${b}:CONTRADICTS`) &&
      !typedEdgeKeys.has(`${b}->${a}:CONTRADICTS`) &&
      !typedEdgeKeys.has(`${a}->${b}:CONTRADICTS_INFERRED`)
    ) {
      typedEdgeKeys.add(`${a}->${b}:CONTRADICTS_INFERRED`);
      elements.push({
        data: {
          id: `conflict-inferred-${idx}-${a}-${b}`,
          source: a,
          target: b,
          label: 'CONTRADICTS (inferred)',
          color: edgeConflictColor,
          lineStyle: 'dashed',
        },
      });
    }
  }
  return elements;
}

export function EvidenceGraph({
  theme = 'dark',
  nodes,
  relationships,
  classifications,
  contradictions = [],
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

    const edgeTextBg = theme === 'light' ? '#f8fafc' : '#0d1117';
    const edgeTextFg = theme === 'light' ? '#334155' : '#e2e8f0';
    const selectedBorder = theme === 'light' ? '#2563eb' : '#58a6ff';
    const elements = buildGraphElements(nodes, relationships, contradictions, classMap, theme);

    if (cyRef.current) {
      cyRef.current.destroy();
    }

    let cy: cytoscape.Core | null = null;
    try {
      cy = cytoscape({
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
              width: 1.8,
              'line-color': 'data(color)',
              'target-arrow-color': 'data(color)',
              'target-arrow-shape': 'triangle',
              'curve-style': 'bezier',
              'control-point-step-size': 28,
              label: 'data(label)',
              'font-size': '8px',
              color: edgeTextFg,
              'text-background-color': edgeTextBg,
              'text-background-opacity': 0.9,
              'text-background-padding': '2px',
            },
          },
          {
            selector: 'edge[lineStyle = "dashed"]',
            style: {
              'line-style': 'dashed',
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

      const activeCy = cy;
      activeCy.on('tap', 'node', (evt) => {
        setSelectedNodeId(evt.target.id());
      });
      activeCy.on('tap', (evt) => {
        if (evt.target === activeCy) setSelectedNodeId(null);
      });
      cyRef.current = activeCy;
    } catch {
      cyRef.current = null;
    }

    return () => {
      cy?.destroy();
      cyRef.current = null;
    };
  }, [theme, nodes, relationships, contradictions, classMap]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div className="graph-legend">
          <span className="pill ok"><span className="pill-dot" />Supported</span>
          <span className="pill bad"><span className="pill-dot" />Contradicted</span>
          <span className="pill warn"><span className="pill-dot" />Stale</span>
          <span className="pill violet"><span className="pill-dot" />Inferred</span>
          <span className="pill accent"><span className="pill-dot" />Unverified</span>
          <span className="pill warn"><span className="pill-dot" />Inconclusive</span>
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

      {nodes.length > 32 && (
        <div style={{ fontSize: 10, color: 'var(--warn)' }}>
          Showing first 32 of {nodes.length} evidence nodes in graph view.
        </div>
      )}

      <div style={{ position: 'relative' }}>
        <div ref={containerRef} className="graph-box" aria-label="OracleTrust Provenance Graph" />
        {nodes.length === 0 && (
          <div
            style={{
              position: 'absolute',
              inset: 16,
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'center',
              justifyContent: 'center',
              textAlign: 'center',
              pointerEvents: 'none',
              gap: 6,
            }}
          >
            <span className="pill accent">OracleTrust Provenance Ready</span>
            <span style={{ fontSize: 11, color: 'var(--text-secondary)', maxWidth: 260 }}>
              Record requirements, specs, bug reports, or test assertions to inspect authority edges and contradictions.
            </span>
          </div>
        )}
      </div>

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
