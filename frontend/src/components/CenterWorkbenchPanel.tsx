import type { ReactNode } from 'react';
import { Code2, FolderTree, GitCompare, History, Play, RotateCcw, Wrench } from 'lucide-react';
import type { CenterTab } from '../hooks/useVeriSpecWorkflow';
import type { ProofReceiptData, RepairResultData } from '../types';
import { CodeDiffViewer } from './CodeDiffViewer';
import { CppCodeEditor } from './CppCodeEditor';

interface CenterWorkbenchPanelProps {
  centerTab: CenterTab;
  onSelectCenterTab: (t: CenterTab) => void;
  code: string;
  onChangeCode: (v: string) => void;
  initialCode: string;
  codeLineCount: number;
  receipt: ProofReceiptData | null;
  repairResult: RepairResultData | null;
  unitCasesJson: string;
  onChangeUnitCasesJson: (v: string) => void;
  astResult: any;
  repoResult: any;
  repoQuery: string;
  onChangeRepoQuery: (v: string) => void;
  repoContext: any;
  busyAction: string | null;
  onVerifySandbox: () => void;
  onAstValidate: () => void;
  onRunUnit: () => void;
  onRunRepair: () => void;
  onRollback: (rev: number) => void;
  onIndexRepo: () => void;
  onSearchRepoContext: () => void;
}

export function CenterWorkbenchPanel(props: CenterWorkbenchPanelProps) {
  const {
    centerTab,
    onSelectCenterTab,
    code,
    onChangeCode,
    initialCode,
    codeLineCount,
    receipt,
    repairResult,
    unitCasesJson,
    onChangeUnitCasesJson,
    astResult,
    repoResult,
    repoQuery,
    onChangeRepoQuery,
    repoContext,
    busyAction,
    onVerifySandbox,
    onAstValidate,
    onRunUnit,
    onRunRepair,
    onRollback,
    onIndexRepo,
    onSearchRepoContext,
  } = props;

  return (
    <section className="pane" aria-label="C++17 Implementation and Diff Workbench">
      <div className="pane-head">
        <div className="tab-bar">
          {([
            ['editor', 'Editor', <Code2 key="i1" size={12} />],
            ['diff', 'Diff View', <GitCompare key="i2" size={12} />],
            ['initial', 'Initial', <History key="i3" size={12} />],
            ['repair', 'Repairs', <Wrench key="i4" size={12} />],
            ['ast', 'AST & Repo', <FolderTree key="i5" size={12} />],
          ] as [CenterTab, string, ReactNode][]).map(([key, label, icon]) => (
            <button
              key={key}
              type="button"
              className={`tab-btn ${centerTab === key ? 'active' : ''}`}
              onClick={() => onSelectCenterTab(key)}
            >
              {icon}
              {label}
            </button>
          ))}
        </div>
        <span className="pill accent mono">{codeLineCount}L · C++17</span>
      </div>

      <div className="code-toolbar">
        <div style={{ display: 'flex', gap: 5, flexWrap: 'wrap' }}>
          <button
            type="button"
            className="btn btn-sm btn-primary"
            disabled={busyAction !== null}
            onClick={onVerifySandbox}
          >
            <Play size={11} /> Compile &amp; Run Sandbox
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={busyAction !== null}
            onClick={onAstValidate}
          >
            AST-Lock Check
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={busyAction !== null}
            onClick={onRunUnit}
          >
            Run Unit Cases
          </button>
          <button
            type="button"
            className="btn btn-sm btn-secondary"
            disabled={busyAction !== null}
            onClick={onRunRepair}
          >
            Bounded Self-Repair
          </button>
        </div>
      </div>

      {centerTab === 'editor' && (
        <CppCodeEditor
          value={code}
          onChange={onChangeCode}
          ariaLabel="Editable C++17 Implementation"
        />
      )}

      {centerTab === 'diff' && (
        <CodeDiffViewer
          initialCode={initialCode}
          finalCode={code}
          initialHash={receipt?.initial_code_hash}
          finalHash={receipt?.final_code_hash}
        />
      )}

      {centerTab === 'initial' && (
        <div className="code-wrap" style={{ padding: 12 }}>
          <pre className="log-pre" style={{ maxHeight: 'none', width: '100%' }}>
            {initialCode}
          </pre>
        </div>
      )}

      {centerTab === 'repair' && (
        <div className="pane-scroll">
          {!repairResult ? (
            <div style={{ color: 'var(--text-muted)', fontSize: 12 }}>
              No bounded repair run executed yet. Edit unit cases below and click <strong>Bounded Self-Repair</strong>.
            </div>
          ) : (
            <>
              <div className="card">
                <div className="card-head">
                  <span>Repair Summary · {repairResult.status}</span>
                  <span className="pill">{repairResult.attempts.length} attempt(s)</span>
                </div>
                <div className="card-body" style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
                  {repairResult.scope}
                </div>
              </div>

              {repairResult.attempts.map((a) => (
                <div key={a.attempt} className="card">
                  <div className="card-head">
                    <span>Attempt #{a.attempt} {a.patch_summary ? `· ${a.patch_summary}` : ''}</span>
                    <span
                      className={`pill ${
                        a.status === 'ACCEPTED'
                          ? 'ok'
                          : ['REJECTED', 'FAILED', 'TIMEOUT', 'REGRESSED', 'BLOCKED', 'COMPILE_FAILED', 'INVALID_PATCH'].includes(
                                String(a.status || '').toUpperCase(),
                              )
                            ? 'bad'
                            : 'warn'
                      }`}
                    >
                      {a.status}
                    </span>
                  </div>
                  <div className="card-body">
                    {a.reason && <div style={{ color: 'var(--bad)', fontSize: 11 }}>{a.reason}</div>}
                    {(a.regressed_cases || []).length > 0 && (
                      <div style={{ color: 'var(--bad)', fontSize: 11 }}>
                        Regressed Cases: {a.regressed_cases?.join(', ')}
                      </div>
                    )}
                    {a.patch && <pre className="log-pre">{a.patch}</pre>}
                  </div>
                </div>
              ))}

              <div className="card">
                <div className="card-head"><span>Preserved Revisions (Rollback Available)</span></div>
                <div className="card-body">
                  {repairResult.revisions.map((rev) => (
                    <div key={rev.revision} className="kv-line" style={{ alignItems: 'center' }}>
                      <span className="mono">
                        Rev {rev.revision} · {rev.sha256.slice(0, 12)}
                      </span>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={busyAction !== null}
                        onClick={() => onRollback(rev.revision)}
                      >
                        <RotateCcw size={11} /> Restore
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            </>
          )}

          <div className="card">
            <div className="card-head"><span>Regression Unit Cases (JSON)</span></div>
            <div className="card-body">
              <textarea
                aria-label="Unit test cases JSON"
                className="textarea mono"
                value={unitCasesJson}
                onChange={(e) => onChangeUnitCasesJson(e.target.value)}
              />
            </div>
          </div>
        </div>
      )}

      {centerTab === 'ast' && (
        <div className="pane-scroll">
          <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
            <button
              type="button"
              className="btn btn-sm btn-primary"
              disabled={busyAction !== null}
              onClick={onIndexRepo}
            >
              Index Workspace RepoGraph
            </button>
            <input
              className="input"
              value={repoQuery}
              onChange={(e) => onChangeRepoQuery(e.target.value)}
              placeholder="Symbol impact / context query..."
            />
            {repoResult?.repository_id && (
              <button
                type="button"
                className="btn btn-sm"
                disabled={busyAction !== null}
                onClick={onSearchRepoContext}
              >
                Search Context
              </button>
            )}
          </div>

          {astResult && (
            <div className="card">
              <div className="card-head">
                <span>AST-Lock Semantic Analysis</span>
                <div style={{ display: 'flex', gap: 5, alignItems: 'center', flexWrap: 'wrap' }}>
                  {(astResult.sandbox_confined === false ||
                    astResult.execution_mode === 'AST_UNSANDBOXED' ||
                    astResult.execution_mode === 'AST_UNAVAILABLE') && (
                    <span className="pill warn">{astResult.execution_mode || 'AST_UNSANDBOXED'}</span>
                  )}
                  <span
                    className={`pill ${
                      astResult.status === 'PASS' || astResult.status === 'SIGNATURE_MATCH'
                        ? 'ok'
                        : astResult.status === 'UNAVAILABLE'
                          ? 'warn'
                          : 'bad'
                    }`}
                  >
                    {astResult.status}
                  </span>
                </div>
              </div>
              <div className="card-body">
                <div className="kv-line">
                  <span className="kv-key">Engine</span>
                  <span className="kv-val mono">{astResult.compiler || 'clang++'}</span>
                </div>
                <div className="kv-line">
                  <span className="kv-key">Functions / Records</span>
                  <span className="kv-val mono">
                    {(astResult.functions || []).map((f: any) => f.name).join(', ') || '-'}
                    {(astResult.records || []).length ? ` | ${(astResult.records || []).map((r: any) => r.name).join(', ')}` : ''}
                  </span>
                </div>
                {(astResult.signature_mismatches || []).length > 0 && (
                  <div style={{ color: 'var(--bad)', fontSize: 11 }}>
                    {astResult.signature_mismatches.join(' · ')}
                  </div>
                )}
                {astResult.diagnostics && <pre className="log-pre">{astResult.diagnostics}</pre>}
              </div>
            </div>
          )}

          {repoResult && (
            <div className="card">
              <div className="card-head">
                <span>RepoGraph · {repoResult.mode}</span>
                <span className="pill ok">{repoResult.file_count} files indexed</span>
              </div>
              <div className="card-body">
                {(repoResult.limitations || []).map((l: string, idx: number) => (
                  <div key={idx} style={{ fontSize: 11, color: 'var(--text-muted)' }}>• {l}</div>
                ))}
                {repoContext?.matches && (
                  <pre className="log-pre">{JSON.stringify(repoContext.matches, null, 2)}</pre>
                )}
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
