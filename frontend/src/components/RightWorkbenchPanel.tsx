import { Suspense, lazy } from 'react';
import { ShieldAlert } from 'lucide-react';
import type { RightTab } from '../hooks/useVeriSpecWorkflow';
import type {
  EvidenceNodeRecord,
  ProofReceiptData,
  RelationshipRecord,
  SpecificationData,
} from '../types';
import { ProofReceiptPanel } from './ProofReceiptPanel';

const LazyEvidenceGraph = lazy(() =>
  import('./EvidenceGraph').then((m) => ({ default: m.EvidenceGraph })),
);

interface RightWorkbenchPanelProps {
  theme: 'dark' | 'light';
  rightTab: RightTab;
  onSelectRightTab: (tab: RightTab) => void;
  onAnalyzeOracleTrust: () => void;
  evidenceNodes: EvidenceNodeRecord[];
  relationships: RelationshipRecord[];
  classifications: any[];
  oracleResult: any;
  onValidateNode: (nodeId: string) => void;
  onRefresh: () => void;
  spec: SpecificationData | null;
  onRunFaultExperiment: () => void;
  faultExpResult: any;
  receipt: ProofReceiptData | null;
  recentReceipts: Array<{ id: string; status: string; created_at: string }>;
  onSelectReceipt: (id: string) => void;
  verificationPlan: ProofReceiptData['verification_plan'];
  strataCompare: any;
  onCompareStrategies: () => void;
  busyAction?: string | null;
  identicalCodes?: boolean;
}

export function RightWorkbenchPanel(props: RightWorkbenchPanelProps) {
  const {
    theme,
    rightTab,
    onSelectRightTab,
    onAnalyzeOracleTrust,
    evidenceNodes,
    relationships,
    classifications,
    oracleResult,
    onValidateNode,
    onRefresh,
    spec,
    onRunFaultExperiment,
    faultExpResult,
    receipt,
    recentReceipts,
    onSelectReceipt,
    verificationPlan,
    strataCompare,
    onCompareStrategies,
    busyAction = null,
    identicalCodes = false,
  } = props;

  return (
    <section className="pane" aria-label="OracleTrust and Verification Receipt">
      <div className="pane-head">
        <div className="tab-bar">
          {([
            ['evidence', 'OracleTrust'],
            ['receipt', 'ProofReceipt'],
            ['plan', 'StrataRoute'],
          ] as [RightTab, string][]).map(([key, label]) => (
            <button
              key={key}
              type="button"
              className={`tab-btn ${rightTab === key ? 'active' : ''}`}
              onClick={() => onSelectRightTab(key)}
            >
              {label}
            </button>
          ))}
        </div>
        <button type="button" className="btn btn-sm" disabled={busyAction !== null} onClick={onAnalyzeOracleTrust}>
          Analyze
        </button>
      </div>

      <div className="pane-scroll">
        {rightTab === 'evidence' && (
          <>
            <Suspense
              fallback={
                <div
                  className="graph-box"
                  style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: 11, color: 'var(--text-muted)' }}
                >
                  Loading OracleTrust provenance graph...
                </div>
              }
            >
              <LazyEvidenceGraph
                theme={theme}
                nodes={evidenceNodes}
                relationships={relationships}
                classifications={classifications}
                contradictions={oracleResult?.contradictions || []}
                onValidateNode={onValidateNode}
                onRefresh={onRefresh}
              />
            </Suspense>

            {oracleResult?.contradictions?.length > 0 && (
              <div className="card">
                <div className="card-head">
                  <span style={{ color: 'var(--bad)', display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                    <ShieldAlert size={13} /> Conflicting Claims ({oracleResult.contradictions.length})
                  </span>
                </div>
                <div className="card-body">
                  {oracleResult.contradictions.map((c: any, idx: number) => (
                    <div key={idx} style={{ fontSize: 11, color: 'var(--bad)' }}>
                      [{c.kind || c.relationship_type}] {c.justification}
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div className="card">
              <div className="card-head"><span>Fault-Contamination Check (Buggy vs Fixed)</span></div>
              <div className="card-body">
                <button
                  type="button"
                  className="btn btn-sm btn-secondary"
                  disabled={!spec || busyAction !== null || identicalCodes}
                  onClick={onRunFaultExperiment}
                >
                  Compare Initial vs Repaired Oracle Sensitivity
                </button>
                {identicalCodes && (
                  <div style={{ fontSize: 10, color: 'var(--text-muted)' }}>
                    Edit the implementation or run Bounded Self-Repair so initial and current sources differ.
                  </div>
                )}
                {faultExpResult && (
                  <div style={{ fontSize: 11 }}>
                    <div className="kv-line">
                      <span className="kv-key">Classification</span>
                      <span className="kv-val mono">{faultExpResult.classification}</span>
                    </div>
                    <div style={{ color: 'var(--text-muted)' }}>{faultExpResult.rationale}</div>
                  </div>
                )}
              </div>
            </div>
          </>
        )}

        {rightTab === 'receipt' && (
          <ProofReceiptPanel
            receipt={receipt}
            recentReceipts={recentReceipts}
            onSelectReceipt={onSelectReceipt}
          />
        )}

        {rightTab === 'plan' && (
          <>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
              <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                Risk/cost verification budgeter
              </span>
              <button
                type="button"
                className="btn btn-sm btn-primary"
                disabled={busyAction !== null}
                onClick={onCompareStrategies}
              >
                Compare 4 Strategies
              </button>
            </div>

            {verificationPlan && (
              <div className="card">
                <div className="card-head">
                  <span>Planned Checks {verificationPlan.plan_status ? `· ${verificationPlan.plan_status}` : ''}</span>
                  <span className="pill">{verificationPlan.actions?.length || 0} selected</span>
                </div>
                <div className="card-body">
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                    {(verificationPlan.risks_detected || verificationPlan.risk_indicators || []).map((r) => (
                      <span key={r} className="pill warn">risk:{r}</span>
                    ))}
                  </div>
                  {(verificationPlan.actions || []).map((a) => (
                    <div key={a.name} className="kv-line">
                      <span className="mono">{a.name} ({a.estimated_seconds}s)</span>
                      <span className="kv-val" style={{ color: 'var(--text-muted)' }}>
                        {a.reason || a.selection_reason}
                      </span>
                    </div>
                  ))}
                  {(verificationPlan.skipped || verificationPlan.unavailable_actions || []).map((u) => (
                    <div key={u.name} className="kv-line">
                      <span className="mono" style={{ color: 'var(--text-muted)' }}>{u.name} [SKIP]</span>
                      <span className="kv-val" style={{ color: 'var(--text-muted)' }}>{u.reason}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {strataCompare?.strategies && (
              <div className="card card-highlight">
                <div className="card-head">
                  <span>4-Strategy Budget Evaluation</span>
                  {strataCompare.execution_status && (
                    <span className={`pill ${strataCompare.execution_status === 'EXECUTED' ? 'ok' : 'warn'}`}>
                      {strataCompare.execution_status}
                    </span>
                  )}
                </div>
                <div className="card-body">
                  {strataCompare.strategies.map((s: any) => {
                    const totalCases =
                      Array.isArray(s.cases) && s.cases.length > 0
                        ? s.cases.length
                        : typeof s.cases === 'number' && s.cases > 0
                          ? s.cases
                          : strataCompare.case_count ?? 6;
                    const wallOrEst =
                      typeof s.actual_wall_seconds === 'number' && s.actual_wall_seconds > 0
                        ? `${s.actual_wall_seconds.toFixed(1)}s wall`
                        : `${s.estimated_total_seconds ?? s.total_estimated_cost_seconds ?? 0}s est`;
                    return (
                      <div key={s.strategy} style={{ marginBottom: 6 }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11 }}>
                          <span className="mono" style={{ fontWeight: s.strategy === 'strataroute_adaptive' ? 700 : 500, color: s.strategy === 'strataroute_adaptive' ? 'var(--ok)' : undefined }}>
                            {s.strategy}
                          </span>
                          <span className="mono">{s.defects_detected}/{totalCases} · {wallOrEst}</span>
                        </div>
                        <div className="bar-track">
                          <div
                            className={`bar-fill ${s.strategy === 'strataroute_adaptive' ? 'bar-fill-winner' : ''}`}
                            style={{ width: `${(s.detection_rate || 0) * 100}%` }}
                          />
                        </div>
                      </div>
                    );
                  })}
                  {strataCompare.disclaimer && (
                    <div style={{ fontSize: 10, color: 'var(--text-muted)', marginTop: 4 }}>
                      {strataCompare.disclaimer}
                    </div>
                  )}
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </section>
  );
}
