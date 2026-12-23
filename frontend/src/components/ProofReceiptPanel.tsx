import { AlertTriangle, CheckCircle2, FileCheck2, HelpCircle, XCircle } from 'lucide-react';
import type { ProofReceiptData } from '../types';

interface ProofReceiptPanelProps {
  receipt: ProofReceiptData | null;
  recentReceipts: Array<{ id: string; status: string; created_at: string }>;
  onSelectReceipt: (id: string) => void;
}

function badgeClass(status?: string | null): string {
  const s = (status || '').toUpperCase();
  if (
    s === 'PASSED' ||
    s === 'PASS' ||
    s === 'VERIFIED' ||
    s === 'VERIFIED_WITHIN_DECLARED_SCOPE' ||
    s === 'VERIFIED_FOR_SPECIFIED_PROPERTY'
  ) {
    return 'ok';
  }
  if (s === 'FAILED' || s === 'BLOCKED' || s === 'RUN_FAILED' || s === 'COMPILE_FAILED') return 'bad';
  if (s === 'INCONCLUSIVE' || s === 'COMPILE_ONLY' || s === 'TIMEOUT' || s === 'PARTIALLY_VERIFIED' || s === 'CANCELLED' || s === 'UNSUPPORTED') return 'warn';
  return 'accent';
}

export function ProofReceiptPanel({ receipt, recentReceipts, onSelectReceipt }: ProofReceiptPanelProps) {
  if (!receipt) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        <div className="card">
          <div className="card-head">
            <span><FileCheck2 size={12} style={{ marginRight: 5 }} />ProofReceipt</span>
            <span className="pill">NOT_RUN</span>
          </div>
          <div className="card-body" style={{ color: 'var(--text-secondary)', fontSize: 11 }}>
            Run a verification pipeline, sandbox compile, or repair job to produce a SHA-256 tamper-evident ProofReceipt.
          </div>
        </div>

        {recentReceipts.length > 0 && (
          <div className="card">
            <div className="card-head"><span>Recent Persisted Receipts</span></div>
            <div className="card-body">
              {recentReceipts.slice(0, 8).map((r, idx) => {
                const rid = String((r as any).id || (r as any).receipt_id || '');
                return (
                  <div key={rid || `receipt-${idx}`} className="kv-line" style={{ alignItems: 'center' }}>
                    <button type="button" className="btn btn-sm" disabled={!rid} onClick={() => rid && onSelectReceipt(rid)}>
                      {(rid || 'unknown').slice(0, 8)}
                    </button>
                    <span className={`pill ${badgeClass(r.status)}`}>{r.status}</span>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </div>
    );
  }

  const cls = badgeClass(receipt.status);
  const execCount = (receipt.executed_checks || []).length;
  const skipCount = (receipt.skipped_checks || receipt.skipped_verification || []).length;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 9 }}>
      <div className="stat-grid">
        <div className="stat-card">
          <div className="stat-label">Verdict</div>
          <div className="stat-value" style={{ fontSize: 14, color: `var(--${cls === 'accent' ? 'accent' : cls})` }}>
            {receipt.status}
          </div>
          <div className="stat-note">Honest status</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Sandbox</div>
          <div className="stat-value mono" style={{ fontSize: 15 }}>
            {typeof receipt.execution_time === 'number' ? `${receipt.execution_time.toFixed(2)}s` : '-'}
          </div>
          <div className="stat-note">
            {receipt.peak_memory_bytes ? `${(receipt.peak_memory_bytes / 1048576).toFixed(1)} MiB RSS` : 'No RSS sample'}
          </div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Coverage</div>
          <div className="stat-value mono" style={{ fontSize: 15, color: 'var(--accent)' }}>
            {execCount}/{execCount + skipCount}
          </div>
          <div className="stat-note">Checks executed</div>
        </div>
      </div>

      <div className="card card-highlight">
        <div className="card-head">
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
            {cls === 'ok' ? <CheckCircle2 size={13} color="var(--ok)" /> :
             cls === 'bad' ? <XCircle size={13} color="var(--bad)" /> :
             cls === 'warn' ? <AlertTriangle size={13} color="var(--warn)" /> :
             <HelpCircle size={13} color="var(--accent)" />}
            ProofReceipt · {receipt.receipt_id.slice(0, 8)}
          </span>
          <span className={`pill ${cls}`}>{receipt.status}</span>
        </div>
        <div className="card-body">
          <div style={{ fontSize: 11, color: 'var(--text-secondary)' }}>{receipt.scope}</div>
          {receipt.reason && (
            <div style={{ fontSize: 11, color: 'var(--warn)' }}>{receipt.reason}</div>
          )}
          <div className="kv-line">
            <span className="kv-key">Compilation</span>
            <span className={`pill ${badgeClass(receipt.compilation_status)}`}>
              {receipt.compilation_status || 'NOT_RUN'}
            </span>
          </div>
          <div className="kv-line">
            <span className="kv-key">Model</span>
            <span className="kv-val mono">{receipt.model_identity || 'unavailable'}</span>
          </div>
          <div className="kv-line">
            <span className="kv-key">Spec SHA-256</span>
            <span className="kv-val mono">{receipt.specification_hash ? receipt.specification_hash.slice(0, 16) : 'none'}</span>
          </div>
          <div className="kv-line">
            <span className="kv-key">Initial / Final Code</span>
            <span className="kv-val mono">
              {receipt.initial_code_hash ? receipt.initial_code_hash.slice(0, 10) : '-'} / {receipt.final_code_hash ? receipt.final_code_hash.slice(0, 10) : '-'}
            </span>
          </div>
          <div className="kv-line">
            <span className="kv-key">Compiler</span>
            <span className="kv-val mono">{receipt.compiler_version || 'not recorded'}</span>
          </div>
          <div className="kv-line">
            <span className="kv-key">Exec Time / Peak RSS</span>
            <span className="kv-val mono">
              {typeof receipt.execution_time === 'number' ? `${receipt.execution_time.toFixed(2)}s` : '-'}
              {receipt.peak_memory_bytes ? ` · ${(receipt.peak_memory_bytes / 1048576).toFixed(1)} MiB` : ''}
            </span>
          </div>
          {receipt.receipt_sha256 && (
            <div className="kv-line">
              <span className="kv-key">Receipt Digest</span>
              <span className="kv-val mono" title={receipt.integrity_note || undefined}>
                {receipt.receipt_sha256.slice(0, 16)}
              </span>
            </div>
          )}
        </div>
      </div>

      <div className="card">
        <div className="card-head"><span>Checks Executed vs Skipped</span></div>
        <div className="card-body">
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
            {(receipt.executed_checks || []).map((c) => (
              <span key={c} className="pill ok">{c}</span>
            ))}
            {(receipt.executed_checks || []).length === 0 && <span className="pill">none</span>}
          </div>
          {(receipt.skipped_checks || receipt.skipped_verification || []).length > 0 && (
            <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 4 }}>
              Skipped: {(receipt.skipped_checks || receipt.skipped_verification || []).join(', ')}
            </div>
          )}
        </div>
      </div>

      {(receipt.test_provenance || (receipt.known_limitations || []).length > 0) && (
        <div className="card">
          <div className="card-head"><span>Oracle Provenance &amp; Known Limitations</span></div>
          <div className="card-body" style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
            {typeof receipt.test_provenance === 'string' && <div>{receipt.test_provenance}</div>}
            {receipt.test_provenance && typeof receipt.test_provenance === 'object' && (
              Object.entries(receipt.test_provenance).map(([k, v]) => (
                <div key={k} className="kv-line">
                  <span className="kv-key mono">{k}</span>
                  <span className="kv-val">{String(v)}</span>
                </div>
              ))
            )}
            {(receipt.known_limitations || []).map((lim, i) => (
              <div key={i} style={{ color: 'var(--text-muted)' }}>• {lim}</div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
