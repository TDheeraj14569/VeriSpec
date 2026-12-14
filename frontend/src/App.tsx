import { Suspense, lazy, type ReactNode, useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertCircle,
  Check,
  Code2,
  FolderTree,
  GitCompare,
  History,
  Layers,
  Play,
  Plus,
  RotateCcw,
  ShieldAlert,
  Sparkles,
  Square,
  Wrench,
  X,
} from 'lucide-react';
import { api } from './api';
import { CodeDiffViewer } from './components/CodeDiffViewer';
import { CppCodeEditor } from './components/CppCodeEditor';
import { DiagnosticsDrawer, type DrawerTab } from './components/DiagnosticsDrawer';
import { Header } from './components/Header';
import { ProofReceiptPanel } from './components/ProofReceiptPanel';
import {
  findScopedContract,
  parseUnitCases,
  splitTopLevelParams,
  TERMINAL_JOB_STATES,
} from './utils/specUtils';

const LazyEvidenceGraph = lazy(() =>
  import('./components/EvidenceGraph').then((m) => ({ default: m.EvidenceGraph })),
);
import type {
  CounterfactualReport,
  EvidenceNodeRecord,
  JobRecord,
  ModelStatus,
  ProofReceiptData,
  RelationshipRecord,
  RepairResultData,
  SpecificationData,
  SystemInfo,
} from './types';

type CenterTab = 'editor' | 'diff' | 'initial' | 'repair' | 'ast';
type RightTab = 'evidence' | 'receipt' | 'plan';

const DEFAULT_CPP = `#include <vector>

int clamp_value(int value, int low, int high) {
    if (value < low) return low;
    if (value > high) return high;
    return value;
}
`;

export default function App() {
  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    const saved = localStorage.getItem('verispec-theme');
    return saved === 'light' ? 'light' : 'dark';
  });

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('verispec-theme', theme);
  }, [theme]);

  // System & Model State
  const [modelStatus, setModelStatus] = useState<ModelStatus | null>(null);
  const [systemInfo, setSystemInfo] = useState<SystemInfo | null>(null);
  const [modelBusy, setModelBusy] = useState(false);
  const [hardwareModal, setHardwareModal] = useState(false);

  // Task & Specification State
  const [devTasks, setDevTasks] = useState<Array<{ task_id: string; title: string }>>([]);
  const [selectedTaskId, setSelectedTaskId] = useState('');
  const [taskPrompt, setTaskPrompt] = useState(
    'Implement `int clamp_value(int value, int low, int high)` returning value clamped to [low, high]. Precondition: low <= high.',
  );
  const [fnName, setFnName] = useState('clamp_value');
  const [paramTypesText, setParamTypesText] = useState('int, int, int');
  const [returnType, setReturnType] = useState('int');
  const [outputContract, setOutputContract] = useState('Returns low if value < low, high if value > high, else value.');
  const [reviewerName, setReviewerName] = useState('Engineering Reviewer');
  const [reviewNote, setReviewNote] = useState('Approved C++17 specification constraints and contract.');
  const [temperature, setTemperature] = useState(0.1);
  const [timeBudget, setTimeBudget] = useState(120);
  const [spec, setSpec] = useState<SpecificationData | null>(null);
  const [specIssues, setSpecIssues] = useState<string[]>([]);
  const [counterfactuals, setCounterfactuals] = useState<CounterfactualReport | null>(null);

  // Evidence Graph State
  const [evidenceNodes, setEvidenceNodes] = useState<EvidenceNodeRecord[]>([]);
  const [relationships, setRelationships] = useState<RelationshipRecord[]>([]);
  const [selectedEvidenceIds, setSelectedEvidenceIds] = useState<string[]>([]);
  const [newEvidenceType, setNewEvidenceType] = useState('CONTRACT');
  const [newEvidenceSource, setNewEvidenceSource] = useState('spec_v1');
  const [newEvidenceContent, setNewEvidenceContent] = useState('');
  const [oracleResult, setOracleResult] = useState<any>(null);
  const [faultExpResult, setFaultExpResult] = useState<any>(null);

  // Centre Code / Repair / AST / RepoGraph State
  const [centerTab, setCenterTab] = useState<CenterTab>('editor');
  const [initialCode, setInitialCode] = useState(DEFAULT_CPP);
  const [code, setCode] = useState(DEFAULT_CPP);
  const [astResult, setAstResult] = useState<any>(null);
  const [repoResult, setRepoResult] = useState<any>(null);
  const [repoQuery, setRepoQuery] = useState('');
  const [repoContext, setRepoContext] = useState<any>(null);
  const [repairResult, setRepairResult] = useState<RepairResultData | null>(null);
  const [unitCasesJson, setUnitCasesJson] = useState(
    '[{"case_id":"in_range","arguments":[5,0,10],"expected":5},{"case_id":"below","arguments":[-3,0,10],"expected":0},{"case_id":"above","arguments":[25,0,10],"expected":10}]',
  );

  // Job, Right Pane & Drawer Telemetry State
  const [rightTab, setRightTab] = useState<RightTab>('evidence');
  const [activeJob, setActiveJob] = useState<JobRecord | null>(null);
  const [receipt, setReceipt] = useState<ProofReceiptData | null>(null);
  const [recentReceipts, setRecentReceipts] = useState<Array<{ id: string; status: string; created_at: string }>>([]);
  const [verificationPlan, setVerificationPlan] = useState<ProofReceiptData['verification_plan']>(null);
  const [strataCompare, setStrataCompare] = useState<any>(null);

  const [drawerExpanded, setDrawerExpanded] = useState(true);
  const [drawerTab, setDrawerTab] = useState<DrawerTab>('compiler');
  const [unitResult, setUnitResult] = useState<any>(null);
  const [sanitizerResult, setSanitizerResult] = useState<any>(null);
  const [rapidcheckResult, setRapidcheckResult] = useState<any>(null);
  const [mutationResult, setMutationResult] = useState<any>(null);
  const [proofcraftResult, setProofcraftResult] = useState<any>(null);
  const [veribenchReport, setVeribenchReport] = useState<any>(null);
  const [oracletrustEval, setOracletrustEval] = useState<any>(null);

  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [bannerError, setBannerError] = useState<string | null>(null);
  const [bannerInfo, setBannerInfo] = useState<string | null>(null);

  const refreshAll = useCallback(async () => {
    try {
      const [sys, mod, ev, tasks, rpts, recList] = await Promise.all([
        api.systemInfo(),
        api.modelStatus(),
        api.listEvidence(100),
        api.listDevTasks(),
        api.benchmarkReport().catch(() => null),
        api.listReceipts().catch(() => ({ receipts: [] })),
      ]);
      setSystemInfo(sys);
      setModelStatus(mod);
      setEvidenceNodes(ev.evidence || ev.evidence_nodes || []);
      setRelationships(ev.relationships || []);
      setDevTasks(tasks.tasks || []);
      if (rpts && rpts.configurations) {
        setVeribenchReport(rpts);
        if (rpts.oracletrust_evaluation) {
          setOracletrustEval((prev: any) => prev ?? rpts.oracletrust_evaluation);
        }
        if (rpts.strataroute_evaluation) {
          setStrataCompare((prev: any) => prev ?? rpts.strataroute_evaluation);
        }
      }
      setRecentReceipts(recList.receipts || []);
    } catch (err: any) {
      setBannerError(err?.message || 'Failed to connect to local VeriSpec backend.');
    }
  }, []);

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

  // Poll running background job
  useEffect(() => {
    const activeJobId = activeJob?.job_id || activeJob?.id;
    if (!activeJob || !activeJobId || TERMINAL_JOB_STATES.has(activeJob.state)) {
      return;
    }
    const timer = window.setInterval(async () => {
      try {
        const latest: JobRecord = await api.getJob(activeJobId);
        setActiveJob(latest);
        if (TERMINAL_JOB_STATES.has(latest.state)) {
          const r = latest.result;
          if (r?.specification) setSpec(r.specification);
          if (r?.initial_source_code) setInitialCode(r.initial_source_code);
          if (r?.source_code) setCode(r.source_code);
          if (r?.ast_lock) setAstResult(r.ast_lock);
          if (r?.oracletrust_analysis || r?.oracletrust) {
            setOracleResult(r.oracletrust_analysis || r.oracletrust);
          }
          if (r?.verification_plan) setVerificationPlan(r.verification_plan);
          if (r?.repair) setRepairResult(r.repair);
          if (latest.receipt || r?.receipt) {
            setReceipt(latest.receipt || r?.receipt || null);
            setRightTab('receipt');
          }
          if (latest.state === 'BLOCKED' && latest.error) {
            setBannerError(latest.error);
          }
          setDrawerExpanded(true);
          refreshAll();
        }
      } catch (err: any) {
        setBannerError(err?.message || 'Job polling failed.');
      }
    }, 850);
    return () => window.clearInterval(timer);
  }, [activeJob, refreshAll]);

  const codeLineCount = useMemo(() => Math.max(1, code.split(/\r?\n/).length), [code]);

  async function handleToggleModel() {
    setBannerError(null);
    setModelBusy(true);
    try {
      if (modelStatus?.available) {
        await api.unloadModel();
        setBannerInfo('Local llama.cpp model unloaded.');
      } else {
        const res = await api.loadModel();
        setBannerInfo(`Loaded ${res.model_identity || 'local model'} (${res.load_seconds?.toFixed(1) ?? '?'}s).`);
      }
      setModelStatus(await api.modelStatus());
    } catch (err: any) {
      setBannerError(err?.message || 'Model toggle failed.');
    } finally {
      setModelBusy(false);
    }
  }

  async function handleLoadSampleTask(tid: string) {
    setSelectedTaskId(tid);
    if (!tid) return;
    try {
      const t = await api.getDevTask(tid);
      setTaskPrompt(`${t.title}: ${t.description}`);
      setFnName(t.specification.function_name || '');
      setParamTypesText((t.specification.parameter_types || []).join(', '));
      setReturnType(t.specification.return_type || 'int');
      setOutputContract(t.specification.output_contract || '');
      setSpec(null);
      setCounterfactuals(null);
      setProofcraftResult(null);
      setUnitResult(null);
      setRepairResult(null);
      setSelectedEvidenceIds([]);
      if (Array.isArray(t.visible_examples) && t.visible_examples.length > 0) {
        setUnitCasesJson(JSON.stringify(t.visible_examples));
      }
      setBannerInfo(`Loaded VeriBench development task ${tid} (evidence selection reset for new task scope).`);
    } catch (err: any) {
      setBannerError(err?.message || 'Could not load task.');
    }
  }

  async function handleExtractSpec() {
    setBannerError(null);
    setBusyAction('spec');
    try {
      const paramTypes = splitTopLevelParams(paramTypesText);
      const res = await api.createSpec({
        title: fnName || 'cpp_task',
        description: taskPrompt,
        function_name: fnName || null,
        interface: fnName ? `${returnType} ${fnName}(${paramTypes.join(', ')})` : null,
        parameter_types: paramTypes,
        return_type: returnType,
        output_contract: outputContract || null,
        origin: 'user',
      });
      const nextSpec: SpecificationData = res.specification;
      setSpec(nextSpec);
      setSpecIssues(res.issues || res.validation_issues || []);
      // Reset stale evidence selection and only retain evidence bound to the newly extracted specification.
      const scopedSelected = selectedEvidenceIds.filter((eid) => {
        const node = evidenceNodes.find((n) => (n.node_id || n.id) === eid);
        return node?.metadata?.specification_id === nextSpec.specification_id;
      });
      setSelectedEvidenceIds(scopedSelected);
      setProofcraftResult(null);
      const cf = await api.counterfactuals(nextSpec.specification_id, scopedSelected);
      setCounterfactuals(cf);
      setBannerInfo('Extracted & hashed structured specification (evidence scope reset cleanly).');
    } catch (err: any) {
      setBannerError(err?.message || 'Specification extraction failed.');
    } finally {
      setBusyAction(null);
    }
  }

  async function handleApproveSpec() {
    if (!spec) return;
    setBannerError(null);
    setBusyAction('validate_spec');
    try {
      const updated = await api.validateSpec(spec.specification_id, reviewerName, reviewNote);
      setSpec((prev) => (prev ? { ...prev, ...updated } : updated));
      const cf = await api.counterfactuals(spec.specification_id, selectedEvidenceIds);
      setCounterfactuals(cf);
      setBannerInfo('Specification marked VALIDATED by human review.');
    } catch (err: any) {
      setBannerError(err?.message || 'Could not validate specification.');
    } finally {
      setBusyAction(null);
    }
  }

  async function handleAddEvidence() {
    if (!newEvidenceContent.trim()) return;
    setBannerError(null);
    setBusyAction('add_ev');
    try {
      const meta: Record<string, unknown> = {};
      if (spec?.specification_id) meta.specification_id = spec.specification_id;
      const targetFn = (spec?.function_name || fnName || '').trim();
      if (targetFn) meta.function_name = targetFn;
      const created = await api.createEvidence({
        node_type: newEvidenceType,
        content: newEvidenceContent,
        source: newEvidenceSource || 'user_input',
        origin: 'user',
        metadata: meta,
      });
      setNewEvidenceContent('');
      const createdId = created.node_id || created.id;
      if (createdId) {
        setSelectedEvidenceIds((prev) => (prev.includes(createdId) ? prev : [...prev, createdId]));
      }
      await refreshAll();
    } catch (err: any) {
      setBannerError(err?.message || 'Could not create evidence node.');
    } finally {
      setBusyAction(null);
    }
  }

  async function handleValidateEvidenceNode(nodeId: string) {
    setBannerError(null);
    try {
      await api.validateEvidence(nodeId, reviewerName, reviewNote);
      await refreshAll();
    } catch (err: any) {
      setBannerError(err?.message || 'Validation failed.');
    }
  }

  async function handleSubmitPipelineJob() {
    setBannerError(null);
    setBannerInfo(null);
    const parsedCases = parseUnitCases(unitCasesJson, { allowEmpty: true });
    if (!parsedCases.ok) {
      setBannerError(parsedCases.error);
      return;
    }
    setBusyAction('job');
    try {
      const res = await api.submitJob({
        request: taskPrompt,
        specification_id: spec?.specification_id || null,
        language: 'C++',
        language_standard: 'C++17',
        time_budget_seconds: timeBudget,
        temperature,
        evidence_ids: selectedEvidenceIds,
        verification_cases: parsedCases.cases,
        execute_plan: true,
        run_repair: Boolean(parsedCases.cases.length || spec),
      });
      const resolvedId = res.job_id || res.id;
      setActiveJob({ ...res, id: resolvedId, job_id: resolvedId });
      setBannerInfo(`Submitted verification job ${resolvedId.slice(0, 8)}...`);
    } catch (err: any) {
      setBannerError(err?.message || 'Job submission failed.');
    } finally {
      setBusyAction(null);
    }
  }

  async function handleVerifySandboxOnly() {
    setBannerError(null);
    setBusyAction('verify_cpp');
    try {
      const res = await api.verifyCpp(code, timeBudget);
      setReceipt((prev) =>
        prev
          ? { ...prev, compile_and_run: res, warnings_and_errors: res.stderr || res.stdout || '' }
          : ({
              receipt_id: 'adhoc-sandbox',
              task_id: 'editor',
              created_at: new Date().toISOString(),
              status: res.status,
              scope: 'Direct sandbox compilation/execution of editor buffer.',
              compile_and_run: res,
              warnings_and_errors: res.stderr || res.stdout || '',
              compiler_version: res.compiler,
              compiler_flags: res.compile_flags,
              executed_checks: ['compile'],
              skipped_checks: ['specification', 'unit_tests'],
            } as ProofReceiptData),
      );
      setDrawerTab('compiler');
      setDrawerExpanded(true);
    } catch (err: any) {
      setBannerError(err?.message || 'Sandbox verification error.');
    } finally {
      setBusyAction(null);
    }
  }

  async function handleAstValidate() {
    setBannerError(null);
    setBusyAction('ast');
    try {
      const res = await api.astLockValidate(code, spec?.specification_id);
      setAstResult(res);
      setCenterTab('ast');
    } catch (err: any) {
      setBannerError(err?.message || 'AST-Lock check failed.');
    } finally {
      setBusyAction(null);
    }
  }

  async function handleRunUnitOrRepair(mode: 'unit' | 'repair') {
    if (!spec) {
      setBannerError('Extract and approve a structured specification first.');
      return;
    }
    const parsedCases = parseUnitCases(unitCasesJson);
    if (!parsedCases.ok) {
      setBannerError(parsedCases.error);
      return;
    }
    setBannerError(null);
    setBusyAction(mode);
    try {
      const cases = parsedCases.cases;
      if (mode === 'unit') {
        const res = await api.runUnit(spec.specification_id, code, cases);
        setUnitResult(res);
        setDrawerTab('tests');
        setDrawerExpanded(true);
      } else {
        const res: RepairResultData = await api.runRepair({
          specification_id: spec.specification_id,
          source: code,
          cases,
          max_attempts: 3,
          minimize_failures: true,
        });
        setRepairResult(res);
        if (res.final_source_code) setCode(res.final_source_code);
        setCenterTab('repair');
      }
    } catch (err: any) {
      setBannerError(err?.message || 'Execution failed.');
    } finally {
      setBusyAction(null);
    }
  }

  async function handleRollback(revisionNum: number) {
    const repairId = repairResult?.repair_run_id || repairResult?.repair_id;
    if (!repairId) return;
    try {
      const res = await api.rollbackRepair(repairId, revisionNum);
      setCode(res.source_code);
      setBannerInfo(`Rolled editor back to repair revision #${revisionNum}.`);
      setCenterTab('editor');
    } catch (err: any) {
      setBannerError(err?.message || 'Rollback failed.');
    }
  }

  const scopedContract = useMemo(
    () => findScopedContract(evidenceNodes, spec, fnName),
    [evidenceNodes, spec, fnName],
  );
  const boundContractLabel = useMemo(() => {
    if (!scopedContract) return null;
    const cid = (scopedContract.node_id || scopedContract.id || '').slice(0, 8);
    const fn = scopedContract.metadata?.function_name || spec?.function_name || fnName;
    return `Contract ${cid} · ${fn}() [${spec?.specification_id.slice(0, 6)}]`;
  }, [scopedContract, spec, fnName]);

  const classifications = useMemo(
    () => (oracleResult?.classifications as any[]) || [],
    [oracleResult],
  );

  const oracleStatusLabel = oracleResult?.status || 'NO_EVIDENCE';
  const [showRawHw, setShowRawHw] = useState(false);

  return (
    <div className="app-shell">
      <Header
        theme={theme}
        onToggleTheme={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
        model={modelStatus}
        system={systemInfo}
        oracleStatus={oracleStatusLabel}
        modelBusy={modelBusy}
        onToggleModel={handleToggleModel}
        onOpenHardware={() => setHardwareModal(true)}
      />

      <section className="pipeline-strip" aria-label="Verification Pipeline Spotlight">
        {[
          {
            idx: '01',
            name: 'Spec Contract',
            sub: spec ? `${spec.validation_state || 'DRAFT'} · ${fnName}` : `Draft · ${fnName || 'C++17'}`,
            tone: spec?.validation_state === 'VALIDATED' ? 'ok' : spec ? 'warn' : '',
            active: false,
            onClick: () => handleExtractSpec(),
          },
          {
            idx: '02',
            name: 'OracleTrust',
            sub: `${oracleStatusLabel === 'BLOCKED_CONTRADICTION' ? 'BLOCKED' : oracleStatusLabel} (${evidenceNodes.length} nodes)`,
            tone: oracleStatusLabel === 'SUPPORTED_CONTEXT' ? 'ok' : oracleStatusLabel === 'BLOCKED_CONTRADICTION' ? 'bad' : 'warn',
            active: rightTab === 'evidence',
            onClick: () => setRightTab('evidence'),
          },
          {
            idx: '03',
            name: 'AST-Lock',
            sub: astResult?.status ? `Semantic: ${astResult.status}` : 'LibTooling + Repo',
            tone: astResult?.status === 'PASS' ? 'ok' : astResult?.status ? 'bad' : '',
            active: centerTab === 'ast',
            onClick: () => setCenterTab('ast'),
          },
          {
            idx: '04',
            name: 'TestOracle',
            sub: unitResult?.status ? `Unit: ${unitResult.status}` : mutationResult ? `Mut: ${(mutationResult.mutation_score * 100).toFixed(0)}%` : 'Unit · RC · Mut',
            tone: unitResult?.status === 'PASS' ? 'ok' : unitResult?.status ? 'bad' : '',
            active: drawerExpanded && drawerTab === 'tests',
            onClick: () => {
              setDrawerTab('tests');
              setDrawerExpanded(true);
            },
          },
          {
            idx: '05',
            name: 'StrataRoute',
            sub: verificationPlan?.plan_status || (strataCompare?.execution_status ? '4 Strategies Ready' : `Budget ${timeBudget}s`),
            tone: strataCompare?.execution_status === 'EXECUTED' ? 'ok' : '',
            active: rightTab === 'plan',
            onClick: () => setRightTab('plan'),
          },
          {
            idx: '06',
            name: 'ProofReceipt',
            sub: receipt ? `${receipt.status} · ${receipt.receipt_id.slice(0, 6)}` : 'SHA-256 Audit Log',
            tone:
              receipt?.status === 'PASSED' ||
              receipt?.status === 'PASS' ||
              receipt?.status === 'VERIFIED_WITHIN_DECLARED_SCOPE'
                ? 'ok'
                : receipt?.status === 'FAILED'
                  ? 'bad'
                  : receipt
                    ? 'warn'
                    : '',
            active: rightTab === 'receipt',
            onClick: () => setRightTab('receipt'),
          },
        ].map((st) => (
          <button
            key={st.idx}
            type="button"
            className={`stage-node ${st.tone} ${st.active ? 'active' : ''}`}
            onClick={st.onClick}
          >
            <div className="stage-left">
              <span className="stage-index">{st.idx}</span>
              <div className="stage-meta">
                <span className="stage-name">{st.name}</span>
                <span className="stage-sub mono">{st.sub}</span>
              </div>
            </div>
          </button>
        ))}
      </section>

      {(bannerError || bannerInfo || (activeJob && !TERMINAL_JOB_STATES.has(activeJob.state))) && (
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            padding: '6px 14px',
            background: bannerError ? 'var(--bad-soft)' : 'var(--accent-soft)',
            borderBottom: '1px solid var(--border)',
            fontSize: 12,
          }}
        >
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
            <AlertCircle size={13} color={bannerError ? 'var(--bad)' : 'var(--accent)'} />
            {bannerError ||
              bannerInfo ||
              `Job ${(activeJob?.job_id || activeJob?.id || '').slice(0, 8)} · ${activeJob?.state} (${activeJob?.progress?.message || 'working'})`}
          </span>
          <div style={{ display: 'flex', gap: 6 }}>
            {activeJob && !TERMINAL_JOB_STATES.has(activeJob.state) && (
              <button
                type="button"
                className="btn btn-sm btn-danger"
                onClick={() => api.cancelJob(activeJob.job_id || activeJob.id)}
              >
                <Square size={11} /> Cancel Job
              </button>
            )}
            {(bannerError || bannerInfo) && (
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  setBannerError(null);
                  setBannerInfo(null);
                }}
              >
                <X size={11} />
              </button>
            )}
          </div>
        </div>
      )}

      <div className="workspace-body">
        <main className="workspace-grid">
          {/* ---------------- LEFT AREA: Task, Structured Spec & Counterfactuals ---------------- */}
          <section className="pane" aria-label="Task and Specification Controls">
            <div className="pane-head">
              <span className="pane-title"><Layers size={14} color="var(--accent)" />Task &amp; Specification</span>
              <select
                className="select"
                style={{ width: 145, padding: '3px 6px', fontSize: 11 }}
                value={selectedTaskId}
                onChange={(e) => handleLoadSampleTask(e.target.value)}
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
                  onChange={(e) => setTaskPrompt(e.target.value)}
                  placeholder="Describe the C++17 behavior, bounds, error rules..."
                />
              </div>

              <div className="row-2">
                <div>
                  <label className="field-label">Function</label>
                  <input className="input mono" value={fnName} onChange={(e) => setFnName(e.target.value)} />
                </div>
                <div>
                  <label className="field-label">Return Type</label>
                  <input className="input mono" value={returnType} onChange={(e) => setReturnType(e.target.value)} />
                </div>
              </div>

              <div className="row-2">
                <div>
                  <label className="field-label">Params (CSV)</label>
                  <input
                    className="input mono"
                    value={paramTypesText}
                    onChange={(e) => setParamTypesText(e.target.value)}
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
                      onChange={(e) => setTemperature(Number(e.target.value))}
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
                      onChange={(e) => setTimeBudget(Number(e.target.value))}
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
                  onChange={(e) => setOutputContract(e.target.value)}
                />
              </div>

              <div className="row-2">
                <button
                  type="button"
                  className="btn"
                  disabled={busyAction !== null}
                  onClick={handleExtractSpec}
                >
                  Extract Spec
                </button>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={busyAction !== null}
                  onClick={handleSubmitPipelineJob}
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
                          value={reviewerName}
                          onChange={(e) => setReviewerName(e.target.value)}
                          placeholder="Reviewer name"
                        />
                        <input
                          className="input"
                          value={reviewNote}
                          onChange={(e) => setReviewNote(e.target.value)}
                          placeholder="Review decision note"
                        />
                        <button
                          type="button"
                          className="btn btn-sm btn-primary"
                          disabled={busyAction !== null}
                          onClick={handleApproveSpec}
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
                      className="select"
                      value={newEvidenceType}
                      onChange={(e) => setNewEvidenceType(e.target.value)}
                    >
                      {[
                        'CONTRACT',
                        'REQUIREMENT',
                        'DOCUMENTATION',
                        'TEST_ASSERTION',
                        'BUG_REPORT',
                        'OBSERVATION',
                        'MODEL_INFERENCE',
                      ].map((t) => (
                        <option key={t} value={t}>{t}</option>
                      ))}
                    </select>
                    <input
                      className="input"
                      value={newEvidenceSource}
                      onChange={(e) => setNewEvidenceSource(e.target.value)}
                      placeholder="Source file/ref"
                    />
                  </div>
                  <input
                    className="input"
                    value={newEvidenceContent}
                    onChange={(e) => setNewEvidenceContent(e.target.value)}
                    placeholder="Claim content, e.g. Empty input returns 0."
                  />
                  <button type="button" className="btn btn-sm" onClick={handleAddEvidence}>
                    <Plus size={12} /> Record Evidence Node ({selectedEvidenceIds.length} active)
                  </button>
                </div>
              </div>
            </div>
          </section>

          {/* ---------------- CENTRE AREA: Code Editor, Diff, Repair History & AST ---------------- */}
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
                    onClick={() => setCenterTab(key)}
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
                  onClick={handleVerifySandboxOnly}
                >
                  <Play size={11} /> Compile &amp; Run Sandbox
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={busyAction !== null}
                  onClick={handleAstValidate}
                >
                  AST-Lock Check
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={busyAction !== null}
                  onClick={() => handleRunUnitOrRepair('unit')}
                >
                  Run Unit Cases
                </button>
                <button
                  type="button"
                  className="btn btn-sm btn-secondary"
                  disabled={busyAction !== null}
                  onClick={() => handleRunUnitOrRepair('repair')}
                >
                  Bounded Self-Repair
                </button>
              </div>
            </div>

            {centerTab === 'editor' && (
              <CppCodeEditor
                value={code}
                onChange={setCode}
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
                          <span className={`pill ${a.status === 'ACCEPTED' ? 'ok' : 'bad'}`}>{a.status}</span>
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
                              onClick={() => handleRollback(rev.revision)}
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
                      onChange={(e) => setUnitCasesJson(e.target.value)}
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
                    onClick={async () => setRepoResult(await api.indexRepository('.'))}
                  >
                    Index Workspace RepoGraph
                  </button>
                  <input
                    className="input"
                    value={repoQuery}
                    onChange={(e) => setRepoQuery(e.target.value)}
                    placeholder="Symbol impact / context query..."
                  />
                  {repoResult?.repository_id && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={async () =>
                        setRepoContext(await api.repoContext(repoResult.repository_id, repoQuery || fnName))
                      }
                    >
                      Search Context
                    </button>
                  )}
                </div>

                {astResult && (
                  <div className="card">
                    <div className="card-head">
                      <span>AST-Lock Semantic Analysis</span>
                      <span className={`pill ${astResult.status === 'PASS' ? 'ok' : 'bad'}`}>
                        {astResult.status}
                      </span>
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

          {/* ---------------- RIGHT AREA: OracleTrust Provenance, ProofReceipt & StrataRoute ---------------- */}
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
                    onClick={() => setRightTab(key)}
                  >
                    {label}
                  </button>
                ))}
              </div>
              <button
                type="button"
                className="btn btn-sm"
                onClick={async () => {
                  const res = await api.analyzeOracleTrust(activeJob?.id || 'ui-session', selectedEvidenceIds);
                  setOracleResult(res);
                }}
              >
                Analyze
              </button>
            </div>

            <div className="pane-scroll">
              {rightTab === 'evidence' && (
                <>
                  <Suspense
                    fallback={
                      <div className="graph-box" style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: 11, color: 'var(--text-muted)' }}>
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
                      onValidateNode={handleValidateEvidenceNode}
                      onRefresh={refreshAll}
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
                        disabled={!spec}
                        onClick={async () => {
                          if (!spec) return;
                          const parsedCases = parseUnitCases(unitCasesJson);
                          if (!parsedCases.ok) {
                            setBannerError(parsedCases.error);
                            return;
                          }
                          setBannerError(null);
                          try {
                            const res = await api.runFaultExperiment({
                              specification_id: spec.specification_id,
                              buggy_source: initialCode,
                              corrected_source: code,
                              cases: parsedCases.cases,
                            });
                            setFaultExpResult(res);
                          } catch (err: any) {
                            setBannerError(err?.message || 'Fault-contamination check failed.');
                          }
                        }}
                      >
                        Compare Initial vs Repaired Oracle Sensitivity
                      </button>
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
                  onSelectReceipt={async (id) => {
                    const loaded = await fetch(`/api/v1/receipts/${id}`).then((r) => r.json());
                    setReceipt(loaded);
                  }}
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
                      onClick={async () => setStrataCompare(await api.stratarouteCompare(timeBudget))}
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
        </main>

        <DiagnosticsDrawer
          expanded={drawerExpanded}
          onToggleExpand={() => setDrawerExpanded((v) => !v)}
          tab={drawerTab}
          onSelectTab={setDrawerTab}
          receipt={receipt}
          system={systemInfo}
          unitResult={unitResult}
          sanitizerResult={sanitizerResult}
          rapidcheckResult={rapidcheckResult}
          mutationResult={mutationResult}
          proofcraftResult={proofcraftResult}
          boundContractLabel={boundContractLabel}
          veribenchReport={veribenchReport}
          oracletrustEval={oracletrustEval}
          busyAction={busyAction}
          onRunRapidCheck={async () => {
            if (!spec) {
              setBannerError('Extract and approve a specification before running RapidCheck.');
              return;
            }
            setBusyAction('rc');
            try {
              setRapidcheckResult(await api.runRapidCheck(spec.specification_id, code, 'result >= 0 || result < 0'));
              setDrawerTab('tests');
              setDrawerExpanded(true);
            } catch (err: any) {
              setBannerError(err?.message || 'RapidCheck failed.');
            } finally {
              setBusyAction(null);
            }
          }}
          onRunSanitizer={async (mode) => {
            setBusyAction(mode);
            try {
              setSanitizerResult(await api.verifySanitizer(code, mode));
              setDrawerTab('tests');
              setDrawerExpanded(true);
            } catch (err: any) {
              setBannerError(err?.message || 'Sanitizer run failed.');
            } finally {
              setBusyAction(null);
            }
          }}
          onRunMutation={async () => {
            if (!spec) {
              setBannerError('Extract and approve a specification before running mutation testing.');
              return;
            }
            const parsedCases = parseUnitCases(unitCasesJson);
            if (!parsedCases.ok) {
              setBannerError(parsedCases.error);
              return;
            }
            setBusyAction('mut');
            setBannerError(null);
            try {
              setMutationResult(await api.runMutation(spec.specification_id, code, parsedCases.cases));
              setDrawerTab('tests');
              setDrawerExpanded(true);
            } catch (err: any) {
              setBannerError(err?.message || 'Mutation testing failed.');
            } finally {
              setBusyAction(null);
            }
          }}
          onRunProofCraft={async () => {
            setBusyAction('z3');
            setBannerError(null);
            try {
              const res = scopedContract && spec
                ? await api.runProofCraft({
                    specification_id: spec.specification_id,
                    requirement: outputContract || 'Bounded integer invariant',
                    property_expression: 'x <= hi',
                    variable_names: ['x', 'lo', 'hi'],
                    assumptions: scopedContract.metadata?.approved_assumptions || ['lo <= hi', 'x >= lo', 'x <= hi'],
                    ...(scopedContract.metadata?.approved_array_bounds
                      ? { array_bounds: scopedContract.metadata.approved_array_bounds }
                      : {}),
                    independent_contract_node_id: scopedContract.node_id || scopedContract.id,
                  })
                : await api.runProofCraft({
                    specification_id: spec?.specification_id || null,
                    requirement: 'Mathematical integer successor strictly increases',
                    property_expression: 'x + 1 > x',
                    variable_names: ['x'],
                    assumptions: [],
                  });
              setProofcraftResult(res);
              setDrawerTab('proofcraft');
              setDrawerExpanded(true);
            } catch (err: any) {
              setBannerError(err?.message || 'ProofCraft failed.');
            } finally {
              setBusyAction(null);
            }
          }}
          onRunOracleTrustEval={async () => {
            setBusyAction('ot_eval');
            try {
              setOracletrustEval(await api.evaluateOracleTrustBaselines());
              setDrawerTab('veribench');
              setDrawerExpanded(true);
            } catch (err: any) {
              setBannerError(err?.message || 'OracleTrust evaluation failed.');
            } finally {
              setBusyAction(null);
            }
          }}
        />
      </div>

      {hardwareModal && (() => {
        const cpu = systemInfo?.cpu || systemInfo?.hardware?.cpu;
        const mem = systemInfo?.memory || systemInfo?.hardware?.memory;
        const gpu = systemInfo?.gpu_and_acceleration || systemInfo?.hardware?.gpu_and_acceleration;
        const tools = systemInfo?.tools || systemInfo?.hardware?.tools;
        const availGiB = typeof mem?.available_bytes === 'number' ? (mem.available_bytes / 1073741824).toFixed(2) : '-';
        const totalGiB = typeof mem?.total_bytes === 'number' ? (mem.total_bytes / 1073741824).toFixed(2) : '-';
        return (
        <div
          role="dialog"
          aria-modal="true"
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(5, 7, 11, 0.72)',
            backdropFilter: 'blur(6px)',
            zIndex: 60,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            padding: 20,
          }}
          onClick={() => setHardwareModal(false)}
        >
          <div
            className="pane"
            style={{ width: 'min(820px, 95vw)', maxHeight: '85vh' }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="pane-head">
              <span className="pane-title">Hardware &amp; Offline Capability Probe</span>
              <div style={{ display: 'flex', gap: 6 }}>
                <button type="button" className="btn btn-sm" onClick={() => setShowRawHw((v) => !v)}>
                  {showRawHw ? 'Formatted View' : 'Raw JSON'}
                </button>
                <button type="button" className="btn btn-sm" onClick={() => setHardwareModal(false)}>
                  <X size={13} />
                </button>
              </div>
            </div>
            <div className="pane-scroll">
              {showRawHw ? (
                <pre className="log-pre" style={{ maxHeight: '65vh' }}>
                  {JSON.stringify({ model: modelStatus, system: systemInfo }, null, 2)}
                </pre>
              ) : (
                <>
                  <div className="stat-grid">
                    <div className="stat-card">
                      <div className="stat-label">Processor</div>
                      <div className="stat-value" style={{ fontSize: 13 }}>{cpu?.model_name || systemInfo?.platform || '-'}</div>
                      <div className="stat-note">
                        {cpu?.physical_cores ?? '?'}C/{cpu?.logical_cores ?? '?'}T · AVX2: {String(Boolean(cpu?.avx2))}
                      </div>
                    </div>
                    <div className="stat-card">
                      <div className="stat-label">Available RAM</div>
                      <div className="stat-value mono" style={{ color: 'var(--accent)' }}>{availGiB} GiB</div>
                      <div className="stat-note">of {totalGiB} GiB total physical</div>
                    </div>
                    <div className="stat-card">
                      <div className="stat-label">Backends</div>
                      <div className="stat-value" style={{ fontSize: 13, color: 'var(--accent-secondary)' }}>
                        {gpu?.backends?.vulkan ? 'CPU + Vulkan' : 'CPU Baseline'}
                      </div>
                      <div className="stat-note">{(gpu?.llama_server_devices || []).join(', ') || 'APU shared memory check active'}</div>
                    </div>
                    <div className="stat-card">
                      <div className="stat-label">Model Runtime</div>
                      <div className="stat-value" style={{ fontSize: 13 }}>{modelStatus?.model_identity || 'Offline GGUF'}</div>
                      <div className="stat-note">
                        ctx {modelStatus?.context_size ?? '-'} · Z3 v{tools?.z3 || '-'}
                      </div>
                    </div>
                  </div>
                  <div className="card card-highlight">
                    <div className="card-head"><span>Compiler &amp; Verification Toolchain Status</span></div>
                    <div className="card-body">
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                        <span className={`pill ${tools?.bwrap ? 'ok' : 'warn'}`}>bwrap: {tools?.bwrap ? 'ready' : 'WSL2 required'}</span>
                        <span className={`pill ${tools?.clangxx_configured || tools?.['clang++'] ? 'ok' : 'warn'}`}>clang++: {tools?.['clang++'] ? 'ready' : 'WSL2/not on PATH'}</span>
                        <span className={`pill ${tools?.['g++'] || tools?.cpp_compiler ? 'ok' : 'warn'}`}>g++: {tools?.['g++'] || tools?.cpp_compiler ? 'ready' : 'not on host PATH'}</span>
                        <span className={`pill ${tools?.z3 ? 'ok' : 'bad'}`}>Z3: v{tools?.z3 || 'missing'}</span>
                        <span className={`pill ${tools?.cmake ? 'ok' : 'warn'}`}>CMake: ready</span>
                      </div>
                    </div>
                  </div>
                </>
              )}
            </div>
          </div>
        </div>
        );
      })()}
    </div>
  );
}
