import { ChevronDown, ChevronUp, Terminal } from 'lucide-react';
import type { ProofReceiptData, SystemInfo } from '../types';

export type DrawerTab = 'compiler' | 'tests' | 'proofcraft' | 'veribench' | 'telemetry';

interface DiagnosticsDrawerProps {
  expanded: boolean;
  onToggleExpand: () => void;
  tab: DrawerTab;
  onSelectTab: (tab: DrawerTab) => void;
  receipt: ProofReceiptData | null;
  system: SystemInfo | null;
  unitResult: any;
  sanitizerResult: any;
  rapidcheckResult: any;
  mutationResult: any;
  proofcraftResult: any;
  boundContractLabel?: string | null;
  parameterTypes?: string[];
  veribenchReport: any;
  oracletrustEval: any;
  rapidcheckProperty: string;
  onChangeRapidcheckProperty: (value: string) => void;
  rapidcheckJustification: string;
  onChangeRapidcheckJustification: (value: string) => void;
  onRunRapidCheck: () => void;
  onRunSanitizer: (mode: 'address' | 'undefined' | 'thread') => void;
  onRunMutation: () => void;
  onRunProofCraft: () => void;
  onRunOracleTrustEval: () => void;
  busyAction: string | null;
}

export function DiagnosticsDrawer({
  expanded,
  onToggleExpand,
  tab,
  onSelectTab,
  receipt,
  system,
  unitResult,
  sanitizerResult,
  rapidcheckResult,
  mutationResult,
  proofcraftResult,
  boundContractLabel,
  parameterTypes = [],
  veribenchReport,
  oracletrustEval,
  rapidcheckProperty,
  onChangeRapidcheckProperty,
  rapidcheckJustification,
  onChangeRapidcheckJustification,
  onRunRapidCheck,
  onRunSanitizer,
  onRunMutation,
  onRunProofCraft,
  onRunOracleTrustEval,
  busyAction,
}: DiagnosticsDrawerProps) {
  const compilerText =
    receipt?.warnings_and_errors ||
    receipt?.compile_and_run?.stderr ||
    receipt?.compile_and_run?.stdout ||
    receipt?.compile_and_run?.reason ||
    'No compiler or sandbox output recorded yet.';

  const tokInfo = receipt?.token_count;
  const latTps = receipt?.tokens_per_second ?? receipt?.inference_latency?.tokens_per_second;
  const latSec = receipt?.inference_latency_seconds ?? receipt?.inference_latency?.total_elapsed_seconds;
  const ttftSec = receipt?.inference_latency?.time_to_first_token_seconds;

  return (
    <section className={`drawer ${expanded ? 'expanded' : 'collapsed'}`} aria-label="Verification Diagnostics Drawer">
      <div
        className="drawer-bar"
        role="button"
        tabIndex={0}
        aria-expanded={expanded}
        onClick={onToggleExpand}
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            onToggleExpand();
          }
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontWeight: 600, fontSize: 12 }}>
            <Terminal size={13} color="var(--accent)" />
            Diagnostics &amp; Benchmarks
          </span>
          <div className="tab-bar" onClick={(e) => e.stopPropagation()}>
            {([
              ['compiler', 'Compiler & Sandbox'],
              ['tests', 'TestOracle & Sanitizers'],
              ['proofcraft', 'ProofCraft Z3'],
              ['veribench', 'VeriBench & Baselines'],
              ['telemetry', 'Hardware & Telemetry'],
            ] as [DrawerTab, string][]).map(([key, label]) => (
              <button
                key={key}
                type="button"
                className={`tab-btn ${tab === key ? 'active' : ''}`}
                onClick={() => {
                  onSelectTab(key);
                  if (!expanded) onToggleExpand();
                }}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          {typeof latTps === 'number' && (
            <span className="pill accent mono">
              {latTps.toFixed(1)} tok/s · {tokInfo?.generated_tokens ?? 0} tok
            </span>
          )}
          {typeof receipt?.execution_time === 'number' && receipt.execution_time > 0 && (
            <span className="pill mono">{receipt.execution_time.toFixed(2)}s sandbox</span>
          )}
          {expanded ? <ChevronDown size={15} /> : <ChevronUp size={15} />}
        </div>
      </div>

      {expanded && (
        <div className="drawer-content">
          {tab === 'compiler' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                <span className="pill">Status: {receipt?.compile_and_run?.status || 'NOT_RUN'}</span>
                <span className="pill mono">
                  Compiler: {receipt?.compiler_version || system?.tools?.cpp_compiler || system?.sandbox?.compiler || 'not detected'}
                </span>
                {(receipt?.compiler_flags || []).length > 0 && (
                  <span className="pill mono">{receipt?.compiler_flags?.join(' ')}</span>
                )}
              </div>
              <pre className="log-pre">{compilerText}</pre>
            </div>
          )}

          {tab === 'tests' && (() => {
            const rcPlaceholder =
              parameterTypes.length >= 3
                ? 'e.g. result >= arg1 and result <= arg2'
                : parameterTypes.length >= 1
                  ? 'e.g. result >= arg0 and result >= 0'
                  : 'e.g. result >= 0';
            const argLegend = parameterTypes.map((t, i) => `arg${i}: ${t}`).join(', ');
            return (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                <input
                  type="text"
                  className="input mono"
                  aria-label="RapidCheck Property Expression"
                  style={{ width: 250 }}
                  value={rapidcheckProperty}
                  onChange={(e) => onChangeRapidcheckProperty(e.target.value)}
                  placeholder={`Reviewed property (${rcPlaceholder})`}
                />
                <input
                  type="text"
                  className="input"
                  aria-label="RapidCheck Property Justification"
                  style={{ width: 220 }}
                  value={rapidcheckJustification}
                  onChange={(e) => onChangeRapidcheckJustification(e.target.value)}
                  placeholder="Spec linkage rationale (>= 5 chars)"
                />
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  disabled={busyAction !== null || !rapidcheckProperty.trim() || rapidcheckJustification.trim().length < 5}
                  onClick={onRunRapidCheck}
                >
                  Run RapidCheck C++17
                </button>
                <button type="button" className="btn btn-sm" disabled={busyAction !== null} onClick={() => onRunSanitizer('address')}>
                  ASan Check
                </button>
                <button type="button" className="btn btn-sm" disabled={busyAction !== null} onClick={() => onRunSanitizer('undefined')}>
                  UBSan Check
                </button>
                <button type="button" className="btn btn-sm" disabled={busyAction !== null} onClick={() => onRunSanitizer('thread')}>
                  TSan Check
                </button>
                <button type="button" className="btn btn-sm btn-secondary" disabled={busyAction !== null} onClick={onRunMutation}>
                  6-Op Mutation Score
                </button>
              </div>
              <div style={{ fontSize: 11, color: 'var(--text-muted)' }} className="mono">
                Allowed symbols: result{argLegend ? `, ${argLegend}` : ''} · Boolean ops: and, or, not (verified non-tautological by Z3)
              </div>
              <div className="row-3">
                <div className="card">
                  <div className="card-head"><span>Unit &amp; RapidCheck</span></div>
                  <div className="card-body">
                    <div className="kv-line">
                      <span className="kv-key">Unit Suite</span>
                      <span className="kv-val mono">{unitResult?.status || 'NOT_RUN'}</span>
                    </div>
                    <div className="kv-line">
                      <span className="kv-key">RapidCheck</span>
                      <span className="kv-val mono">{rapidcheckResult?.status || 'NOT_RUN'}</span>
                    </div>
                    {rapidcheckResult?.shrunk_counterexample && (
                      <div style={{ fontSize: 11, color: 'var(--bad)' }} className="mono">
                        Shrunk: {rapidcheckResult.shrunk_counterexample}
                      </div>
                    )}
                  </div>
                </div>
                <div className="card">
                  <div className="card-head"><span>Sanitizers</span></div>
                  <div className="card-body">
                    <div className="kv-line">
                      <span className="kv-key">
                        {sanitizerResult?.sanitizer
                          ? `Sanitizer (${String(sanitizerResult.sanitizer)
                              .replace(/\baddress\b/gi, 'ASAN')
                              .replace(/\bundefined\b/gi, 'UBSAN')
                              .replace(/\bthread\b/gi, 'TSAN')
                              .toUpperCase()})`
                          : 'Last Sanitizer'}
                      </span>
                      <span className="kv-val mono">{sanitizerResult?.status || 'NOT_RUN'}</span>
                    </div>
                    <div style={{ fontSize: 11, color: 'var(--text-secondary)' }} className="mono">
                      {(sanitizerResult?.stderr || sanitizerResult?.reason || 'Select ASan/UBSan/TSan above.').slice(0, 160)}
                    </div>
                  </div>
                </div>
                <div className="card">
                  <div className="card-head"><span>Mutation Testing</span></div>
                  <div className="card-body">
                    <div className="kv-line">
                      <span className="kv-key">Killed / Survived</span>
                      <span className="kv-val mono">
                        {mutationResult ? `${mutationResult.killed}/${mutationResult.survived}` : 'NOT_RUN'}
                      </span>
                    </div>
                    <div className="kv-line">
                      <span className="kv-key">Mutation Score</span>
                      <span className="kv-val mono">
                        {typeof mutationResult?.mutation_score === 'number'
                          ? `${(mutationResult.mutation_score * 100).toFixed(1)}%`
                          : '-'}
                      </span>
                    </div>
                  </div>
                </div>
              </div>
            </div>
            );
          })()}

          {tab === 'proofcraft' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                <button type="button" className="btn btn-sm btn-primary" disabled={busyAction !== null} onClick={onRunProofCraft}>
                  Check Formal Property with Z3
                </button>
                {boundContractLabel ? (
                  <span className="pill ok mono">{boundContractLabel}</span>
                ) : (
                  <span className="pill warn">Unbounded baseline property (no scoped contract bound)</span>
                )}
                {proofcraftResult && (
                  <span className={`pill ${proofcraftResult.status === 'VERIFIED_FOR_SPECIFIED_PROPERTY' ? 'ok' : 'warn'}`}>
                    {proofcraftResult.status}
                  </span>
                )}
                {proofcraftResult?.solver_version && (
                  <span className="pill mono">Z3 v{proofcraftResult.solver_version}</span>
                )}
              </div>
              <pre className="log-pre">
                {proofcraftResult
                  ? JSON.stringify(
                      {
                        property: proofcraftResult.formal_property,
                        status: proofcraftResult.status,
                        counterexample: proofcraftResult.counterexample,
                        smt2: proofcraftResult.intermediate_representation?.smt2,
                        scope: proofcraftResult.scope,
                      },
                      null,
                      2,
                    )
                  : 'Run ProofCraft to inspect SMT-LIB2 intermediate representation, solver version, and counterexamples.'}
              </pre>
            </div>
          )}

          {tab === 'veribench' && (() => {
            const configs = veribenchReport?.configurations || [];
            const completeCfg = configs.find((c: any) => c.configuration === 'G_complete_system') || configs[configs.length - 1];
            const otComplete = oracletrustEval?.baselines?.find((b: any) => b.baseline === 'oracletrust_complete');
            const srRows = veribenchReport?.strataroute_evaluation?.strategies || [];
            const srWinner = srRows.find((s: any) => s.strategy === 'strataroute_adaptive');
            return (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', justifyContent: 'space-between' }}>
                <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                  <button type="button" className="btn btn-sm btn-primary" disabled={busyAction !== null} onClick={onRunOracleTrustEval}>
                    Run OracleTrust 50-Scenario Eval
                  </button>
                  {veribenchReport?.task_count && (
                    <span className="pill ok">
                      <span className="pill-dot" />
                      VeriBench: {veribenchReport.task_count} unseen tasks ({(veribenchReport.splits || []).join(', ')})
                    </span>
                  )}
                </div>
                {veribenchReport?.model_identity && (
                  <span className="pill accent mono">{veribenchReport.model_identity}</span>
                )}
              </div>

              {(completeCfg || otComplete || srWinner) && (
                <div className="stat-grid">
                  {completeCfg && (
                    <div className="stat-card">
                      <div className="stat-label">G Complete Post-Repair</div>
                      <div className="stat-value mono" style={{ color: 'var(--ok)' }}>
                        {(completeCfg.post_repair_correctness * 100).toFixed(1)}%
                      </div>
                      <div className="stat-note">
                        {completeCfg.post_repair_passed}/{completeCfg.task_count} passed ·{' '}
                        {(completeCfg.false_accepts_count ?? completeCfg.false_acceptances) !== undefined
                          ? `${completeCfg.false_accepts_count ?? completeCfg.false_acceptances} false accept`
                          : `${Math.max(0, Number(completeCfg.task_count || 0) - Number(completeCfg.post_repair_passed || 0))} failed`}
                      </div>
                    </div>
                  )}
                  {completeCfg && (() => {
                    const tp = Number(completeCfg.fault_probe_tp ?? 0);
                    const fn = Number(completeCfg.fault_probe_fn ?? 0);
                    const total = tp + fn;
                    const recallText = total > 0 ? `${((tp / total) * 100).toFixed(1)}%` : 'N/A';
                    return (
                      <div className="stat-card">
                        <div className="stat-label">Fault Probes (OracleTrust)</div>
                        <div className="stat-value mono" style={{ color: 'var(--accent)' }}>
                          {recallText}
                        </div>
                        <div className="stat-note">
                          {total > 0 ? `${tp}/${total} caught` : '0/0 probes'} · P95 {Number(completeCfg.p95_latency_seconds || 0).toFixed(0)}s
                        </div>
                      </div>
                    );
                  })()}
                  {otComplete && (() => {
                    const totalScenarios = otComplete.total_scenarios ?? otComplete.scenario_count ?? 50;
                    const prec = otComplete.fault_contamination_detection?.precision;
                    const precText = otComplete.fault_contamination_detection?.precision_label
                      ?? (typeof prec === 'number' ? `${(prec * 100).toFixed(1)}%` : 'N/A');
                    return (
                      <div className="stat-card">
                        <div className="stat-label">OracleTrust {totalScenarios}-Scenario</div>
                        <div className="stat-value mono" style={{ color: 'var(--accent-secondary)' }}>
                          {(otComplete.exact_accuracy * 100).toFixed(1)}%
                        </div>
                        <div className="stat-note">
                          {otComplete.exact_matches}/{totalScenarios} exact · {precText} prec
                        </div>
                      </div>
                    );
                  })()}
                  {srWinner && (
                    <div className="stat-card">
                      <div className="stat-label">StrataRoute Adaptive</div>
                      <div className="stat-value mono" style={{ color: 'var(--ok)' }}>
                        {srWinner.defects_detected}/{srWinner.total_cases ?? srWinner.case_count ?? 6}
                      </div>
                      <div className="stat-note">
                        {Number(srWinner.actual_wall_seconds || 0).toFixed(1)}s real sandbox wall
                      </div>
                    </div>
                  )}
                </div>
              )}

              {veribenchReport?.configurations && (
                <div className="table-wrap">
                  <table className="table">
                    <thead>
                      <tr>
                        <th>Configuration</th>
                        <th>Compile</th>
                        <th>1st-Attempt</th>
                        <th>Post-Repair</th>
                        <th>False Accept</th>
                        <th>Fault Prec / Rec</th>
                        <th>Med / P95</th>
                      </tr>
                    </thead>
                    <tbody>
                      {veribenchReport.configurations.map((c: any) => (
                        <tr key={c.configuration} className={c.configuration === 'G_complete_system' ? 'row-highlight' : ''}>
                          <td className="mono" style={{ fontWeight: c.configuration === 'G_complete_system' ? 700 : 500 }}>
                            {c.configuration}
                          </td>
                          <td className="mono">{(c.first_attempt_compilation_rate * 100).toFixed(1)}%</td>
                          <td className="mono">{(c.first_attempt_hidden_test_correctness * 100).toFixed(1)}%</td>
                          <td className="mono" style={{ color: 'var(--accent)', fontWeight: 700 }}>
                            {(c.post_repair_correctness * 100).toFixed(1)}%
                          </td>
                          <td className="mono">{(c.false_acceptance_rate * 100).toFixed(1)}%</td>
                          <td className="mono">
                            {typeof c.fault_contaminating_test_detection_precision === 'number'
                              ? `${(c.fault_contaminating_test_detection_precision * 100).toFixed(1)}%`
                              : 'n/a'}{' '}
                            /{' '}
                            {typeof c.fault_contaminating_test_detection_recall === 'number'
                              ? `${(c.fault_contaminating_test_detection_recall * 100).toFixed(1)}%`
                              : 'n/a'}
                          </td>
                          <td className="mono">{Number(c.median_latency_seconds).toFixed(1)}s / {Number(c.p95_latency_seconds).toFixed(0)}s</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              {oracletrustEval?.baselines && (
                <div className="table-wrap">
                  <table className="table">
                    <thead>
                      <tr>
                        <th>OracleTrust Baseline (50 Scenarios)</th>
                        <th>Exact Accuracy</th>
                        <th>Fault F1</th>
                        <th>False Acceptance</th>
                      </tr>
                    </thead>
                    <tbody>
                      {oracletrustEval.baselines.map((b: any) => (
                        <tr key={b.baseline} className={b.baseline === 'oracletrust_complete' ? 'row-highlight' : ''}>
                          <td className="mono" style={{ fontWeight: b.baseline === 'oracletrust_complete' ? 700 : 500 }}>
                            {b.baseline}
                          </td>
                          <td className="mono" style={{ color: b.baseline === 'oracletrust_complete' ? 'var(--ok)' : undefined, fontWeight: 600 }}>
                            {(b.exact_accuracy * 100).toFixed(1)}% ({b.exact_matches}/50)
                          </td>
                          <td className="mono">{b.fault_contamination_detection?.f1}</td>
                          <td className="mono">{(b.false_acceptance_rate * 100).toFixed(1)}%</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
            );
          })()}

          {tab === 'telemetry' && (() => {
            const cpuName = system?.cpu?.model_name ?? system?.hardware?.cpu?.model_name ?? system?.platform ?? system?.os ?? '-';
            const availBytes = system?.memory?.available_bytes ?? system?.hardware?.memory?.available_bytes;
            const devices = system?.gpu_and_acceleration?.llama_server_devices ?? system?.hardware?.gpu_and_acceleration?.llama_server_devices ?? [];
            const backends = system?.gpu_and_acceleration?.backends ?? system?.hardware?.gpu_and_acceleration?.backends;
            const activeBackends = backends ? Object.entries(backends).filter(([, ok]) => ok).map(([k]) => k.toUpperCase()) : [];
            const deviceLabel = devices.length > 0 ? devices.join(', ') : (activeBackends.length > 0 ? activeBackends.join(' + ') : 'CPU baseline');
            return (
              <div className="row-3">
                <div className="card card-highlight">
                  <div className="card-head"><span>Compute &amp; RAM</span></div>
                  <div className="card-body">
                    <div className="kv-line">
                      <span className="kv-key">CPU</span>
                      <span className="kv-val">{cpuName}</span>
                    </div>
                    <div className="kv-line">
                      <span className="kv-key">Available RAM</span>
                      <span className="kv-val mono">
                        {typeof availBytes === 'number'
                          ? `${(availBytes / 1073741824).toFixed(2)} GiB`
                          : '-'}
                      </span>
                    </div>
                  </div>
                </div>
                <div className="card card-highlight">
                  <div className="card-head"><span>Inference Telemetry</span></div>
                  <div className="card-body">
                    <div className="kv-line">
                      <span className="kv-key">Prompt / Generated</span>
                      <span className="kv-val mono">
                        {tokInfo?.prompt_tokens ?? '-'} / {tokInfo?.generated_tokens ?? '-'} tok
                      </span>
                    </div>
                    <div className="kv-line">
                      <span className="kv-key">TTFT / Latency / Speed</span>
                      <span className="kv-val mono">
                        {typeof ttftSec === 'number' ? `${ttftSec.toFixed(2)}s` : typeof latSec === 'number' ? `${latSec.toFixed(2)}s` : '-'}
                        {' · '}
                        {typeof latTps === 'number' ? `${latTps.toFixed(1)} t/s` : '-'}
                      </span>
                    </div>
                  </div>
                </div>
                <div className="card card-highlight">
                  <div className="card-head"><span>Acceleration Backends</span></div>
                  <div className="card-body">
                    <div className="kv-line">
                      <span className="kv-key">Devices</span>
                      <span className="kv-val">{deviceLabel}</span>
                    </div>
                  </div>
                </div>
              </div>
            );
          })()}
        </div>
      )}
    </section>
  );
}
