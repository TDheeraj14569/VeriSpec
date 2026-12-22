import { Check, Layers, Plus, Sparkles } from 'lucide-react';
import type { CounterfactualReport, SpecificationData } from '../types';

interface TaskSpecPanelProps {
  devTasks: Array<{ task_id: string; title: string }>;
  selectedTaskId: string;
  onSelectTask: (id: string) => void;
  taskPrompt: string;
  onChangePrompt: (v: string) => void;
  fnName: string;
  onChangeFnName: (v: string) => void;
  returnType: string;
  onChangeReturnType: (v: string) => void;
  paramTypesText: string;
  onChangeParamTypes: (v: string) => void;
  temperature: number;
  onChangeTemperature: (v: number) => void;
  timeBudget: number;
  onChangeTimeBudget: (v: number) => void;
  outputContract: string;
  onChangeOutputContract: (v: string) => void;
  busyAction: string | null;
  onExtractSpec: () => void;
  onSubmitJob: () => void;
  spec: SpecificationData | null;
  specIssues: string[];
  reviewerName: string;
  onChangeReviewerName: (v: string) => void;
  reviewNote: string;
  onChangeReviewNote: (v: string) => void;
  onApproveSpec: () => void;
  counterfactuals: CounterfactualReport | null;
  newEvidenceType: string;
  onChangeNewEvidenceType: (v: string) => void;
  newEvidenceSource: string;
  onChangeNewEvidenceSource: (v: string) => void;
  newEvidenceContent: string;
  onChangeNewEvidenceContent: (v: string) => void;
  selectedEvidenceCount: number;
  onAddEvidence: () => void;
}

export function TaskSpecPanel(props: TaskSpecPanelProps) {
  const {
    devTasks,
    selectedTaskId,
    onSelectTask,
    taskPrompt,
    onChangePrompt,
    fnName,
    onChangeFnName,
    returnType,
    onChangeReturnType,
    paramTypesText,
    onChangeParamTypes,
    temperature,
    onChangeTemperature,
    timeBudget,
    onChangeTimeBudget,
    outputContract,
    onChangeOutputContract,
    busyAction,
    onExtractSpec,
    onSubmitJob,
    spec,
    specIssues,
    reviewerName,
    onChangeReviewerName,
    reviewNote,
    onChangeReviewNote,
    onApproveSpec,
    counterfactuals,
    newEvidenceType,
    onChangeNewEvidenceType,
    newEvidenceSource,
    onChangeNewEvidenceSource,
    newEvidenceContent,
    onChangeNewEvidenceContent,
    selectedEvidenceCount,
    onAddEvidence,
  } = props;

  const trimmedReviewer = reviewerName.trim();
  const trimmedNote = reviewNote.trim();
  const noteTooShort = trimmedNote.length > 0 && trimmedNote.length < 8;
  const canSubmitReview = trimmedReviewer.length >= 2 && trimmedNote.length >= 8;

  return (
    <section className="pane" aria-label="Task and Specification Controls">
      <div className="pane-head">
        <span className="pane-title"><Layers size={14} color="var(--accent)" />Task &amp; Specification</span>
        <select
          className="select"
          style={{ width: 145, padding: '3px 6px', fontSize: 11 }}
          value={selectedTaskId}
          onChange={(e) => onSelectTask(e.target.value)}
          aria-label="Load VeriBench task"
        >
          <option value="">Sample VeriBench...</option>
          {devTasks.map((t) => (
            <option key={t.task_id} value={t.task_id}>
              {t.task_id}: {t.title}
            </option>
          ))}
        </select>
      </div>

      <div className="pane-scroll">
        <div>
          <label className="field-label">C++17 Task Prompt</label>
          <textarea
            className="textarea"
            value={taskPrompt}
            onChange={(e) => onChangePrompt(e.target.value)}
            placeholder="Describe the C++17 behavior, bounds, error rules..."
          />
        </div>

        <div className="row-2">
          <div>
            <label className="field-label">Function</label>
            <input className="input mono" value={fnName} onChange={(e) => onChangeFnName(e.target.value)} />
          </div>
          <div>
            <label className="field-label">Return Type</label>
            <input className="input mono" value={returnType} onChange={(e) => onChangeReturnType(e.target.value)} />
          </div>
        </div>

        <div className="row-2">
          <div>
            <label className="field-label">Params (CSV)</label>
            <input
              className="input mono"
              value={paramTypesText}
              onChange={(e) => onChangeParamTypes(e.target.value)}
            />
          </div>
          <div className="row-2">
            <div>
              <label className="field-label">Temp</label>
              <input
                className="input mono"
                type="number"
                step="0.05"
                min="0"
                max="2"
                value={temperature}
                onChange={(e) => onChangeTemperature(Number(e.target.value))}
              />
            </div>
            <div>
              <label className="field-label">Budget (s)</label>
              <input
                className="input mono"
                type="number"
                min="1"
                max="600"
                value={timeBudget}
                onChange={(e) => onChangeTimeBudget(Number(e.target.value))}
              />
            </div>
          </div>
        </div>

        <div>
          <label className="field-label">Output Contract</label>
          <textarea
            className="textarea"
            style={{ minHeight: 48 }}
            value={outputContract}
            onChange={(e) => onChangeOutputContract(e.target.value)}
          />
        </div>

        <div className="row-2">
          <button
            type="button"
            className="btn"
            disabled={busyAction !== null}
            onClick={onExtractSpec}
          >
            Extract Spec
          </button>
          <button
            type="button"
            className="btn btn-primary"
            disabled={busyAction !== null}
            onClick={onSubmitJob}
          >
            <Sparkles size={13} /> Generate &amp; Verify
          </button>
        </div>

        {spec && (
          <div className="card card-highlight">
            <div className="card-head">
              <span>Specification · {(spec.content_hash || spec.specification_id || '').slice(0, 8)}</span>
              <span className={`pill ${spec.validation_state === 'VALIDATED' ? 'ok' : 'warn'}`}>
                {spec.validation_state || 'DRAFT'}
              </span>
            </div>
            <div className="card-body">
              <div className="kv-line">
                <span className="kv-key">Interface</span>
                <span className="kv-val mono">{spec.interface || spec.function_name || '-'}</span>
              </div>
              {(spec.ambiguity_items || []).length > 0 && (
                <div style={{ fontSize: 11, color: 'var(--warn)' }}>
                  <strong>Ambiguities ({spec.ambiguity_items.length}):</strong>{' '}
                  {spec.ambiguity_items.join(' · ')}
                </div>
              )}
              {(spec.model_assumptions || []).length > 0 && (
                <div style={{ fontSize: 11, color: 'var(--warn)' }}>
                  <strong>Model Assumptions:</strong> {spec.model_assumptions.join(' · ')}
                </div>
              )}
              {specIssues.length > 0 && (
                <div style={{ fontSize: 11, color: 'var(--bad)' }}>
                  Issues: {specIssues.join(' · ')}
                </div>
              )}
              {spec.validation_state !== 'VALIDATED' && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginTop: 4 }}>
                  <input
                    className="input"
                    aria-label="Reviewer Name"
                    value={reviewerName}
                    onChange={(e) => onChangeReviewerName(e.target.value)}
                    placeholder="Enter operator reviewer name (required)..."
                  />
                  <input
                    className="input"
                    aria-label="Review Decision Note"
                    value={reviewNote}
                    onChange={(e) => onChangeReviewNote(e.target.value)}
                    placeholder="Enter explicit review decision rationale (min 8 chars)..."
                  />
                  <div style={{ fontSize: 10.5, color: noteTooShort ? 'var(--bad)' : 'var(--text-muted)' }}>
                    {noteTooShort
                      ? `Review rationale needs ${8 - trimmedNote.length} more character(s) (minimum 8 required).`
                      : 'Reviewer name (>= 2 chars) and decision note (>= 8 chars) required to authorize.'}
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm btn-primary"
                    disabled={busyAction !== null || !canSubmitReview}
                    onClick={onApproveSpec}
                    title={canSubmitReview ? 'Lock specification as VALIDATED' : 'Enter reviewer name (>= 2 chars) and decision note (>= 8 chars)'}
                  >
                    <Check size={12} /> Approve &amp; Lock Specification
                  </button>
                </div>
              )}
            </div>
          </div>
        )}

        {counterfactuals && counterfactuals.challenges.length > 0 && (
          <div className="card">
            <div className="card-head">
              <span>Counterfactual Challenges</span>
              <span className="pill warn">{counterfactuals.specification_status}</span>
            </div>
            <div className="card-body">
              {counterfactuals.challenges.map((ch) => (
                <div key={ch.challenge_id} style={{ borderBottom: '1px solid var(--border)', paddingBottom: 5 }}>
                  <div className="mono" style={{ fontSize: 11, color: 'var(--accent)' }}>
                    {ch.discriminating_input}
                  </div>
                  <div style={{ fontSize: 10, color: 'var(--text-muted)' }}>
                    {ch.candidate_interpretations.map((c) => c.interpretation).join(' vs ')}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        <div className="card">
          <div className="card-head"><span>Add OracleTrust Evidence</span></div>
          <div className="card-body">
            <div className="row-2">
              <select
                aria-label="Evidence Node Type"
                className="select"
                value={newEvidenceType}
                onChange={(e) => onChangeNewEvidenceType(e.target.value)}
              >
                {[
                  'CONTRACT',
                  'REQUIREMENT',
                  'DOCUMENTATION',
                  'TEST_ASSERTION',
                  'BUG_REPORT',
                  'OBSERVATION',
                  'REFERENCE_BEHAVIOUR',
                  'IMPLEMENTATION_VERSION',
                  'MODEL_INFERENCE',
                ].map((t) => (
                  <option key={t} value={t}>{t}</option>
                ))}
              </select>
              <input
                className="input"
                value={newEvidenceSource}
                onChange={(e) => onChangeNewEvidenceSource(e.target.value)}
                placeholder="Source file/ref"
              />
            </div>
            <input
              className="input"
              value={newEvidenceContent}
              onChange={(e) => onChangeNewEvidenceContent(e.target.value)}
              placeholder="Claim content, e.g. Empty input returns 0."
            />
            <button type="button" className="btn btn-sm" onClick={onAddEvidence}>
              <Plus size={12} /> Record Evidence Node ({selectedEvidenceCount} active)
            </button>
          </div>
        </div>
      </div>
    </section>
  );
}
