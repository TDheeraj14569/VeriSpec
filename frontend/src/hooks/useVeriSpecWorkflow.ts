import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { api, getOperatorToken, setOperatorToken } from '../api';
import type { DrawerTab } from '../components/DiagnosticsDrawer';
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
} from '../types';
import {
  findScopedContract,
  parseUnitCases,
  splitTopLevelParams,
  TERMINAL_JOB_STATES,
} from '../utils/specUtils';

export type CenterTab = 'editor' | 'diff' | 'initial' | 'repair' | 'ast';
export type RightTab = 'evidence' | 'receipt' | 'plan';

export const DEFAULT_CPP = `#include <vector>

int clamp_value(int value, int low, int high) {
    if (value < low) return low;
    if (value > high) return high;
    return value;
}
`;

export function useVeriSpecWorkflow() {
  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    try {
      const saved = window.localStorage.getItem('verispec-theme');
      return saved === 'light' ? 'light' : 'dark';
    } catch {
      return 'dark';
    }
  });

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    try {
      window.localStorage.setItem('verispec-theme', theme);
    } catch {
      // Retain in-memory theme state when storage access is blocked (e.g. strict sandboxed browsers).
    }
  }, [theme]);

  // Runtime Operator Auth State (never baked into Vite bundle)
  const [operatorTokenInput, setOperatorTokenInput] = useState(() => getOperatorToken());
  const [operatorTokenActive, setOperatorTokenActive] = useState(() => Boolean(getOperatorToken()));
  const [tokenPopoverOpen, setTokenPopoverOpen] = useState(false);

  // System & Model State
  const [modelStatus, setModelStatus] = useState<ModelStatus | null>(null);
  const [systemInfo, setSystemInfo] = useState<SystemInfo | null>(null);
  const [modelBusy, setModelBusy] = useState(false);
  const [hardwareModal, setHardwareModal] = useState(false);
  const [showRawHw, setShowRawHw] = useState(false);

  // Task & Specification State (reviewer fields start intentionally empty)
  const [devTasks, setDevTasks] = useState<Array<{ task_id: string; title: string }>>([]);
  const [selectedTaskId, setSelectedTaskId] = useState('');
  const [taskPrompt, setTaskPrompt] = useState(
    'Implement `int clamp_value(int value, int low, int high)` returning value clamped to [low, high]. Precondition: low <= high.',
  );
  const [fnName, setFnName] = useState('clamp_value');
  const [paramTypesText, setParamTypesText] = useState('int, int, int');
  const [returnType, setReturnType] = useState('int');
  const [outputContract, setOutputContract] = useState('Returns low if value < low, high if value > high, else value.');
  const [reviewerName, setReviewerName] = useState('');
  const [reviewNote, setReviewNote] = useState('');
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
  const activeJobIdRef = useRef<string | null>(null);
  const [receipt, setReceipt] = useState<ProofReceiptData | null>(null);
  const [recentReceipts, setRecentReceipts] = useState<Array<{ id: string; status: string; created_at: string }>>([]);
  const [verificationPlan, setVerificationPlan] = useState<ProofReceiptData['verification_plan']>(null);
  const [strataCompare, setStrataCompare] = useState<any>(null);

  const [drawerExpanded, setDrawerExpanded] = useState(true);
  const [rapidcheckProperty, setRapidcheckProperty] = useState('');
  const [rapidcheckJustification, setRapidcheckJustification] = useState('');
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

  const handleApiError = useCallback((err: any, fallback: string) => {
    const msg = String(err?.message || fallback);
    if (msg.includes('X-VeriSpec-Operator-Token')) {
      setTokenPopoverOpen(true);
    }
    setBannerError(msg);
  }, []);

  const refreshAll = useCallback(async (opts?: { clearError?: boolean }) => {
    try {
      const health = await api.health();
      if (health?.operator_token_required && !health?.operator_token_configured) {
        setSystemInfo(null);
        setTokenPopoverOpen(false);
        setBannerError('Server misconfigured: VERISPEC_OPERATOR_TOKEN is required by strict server mode but is not configured on the backend; set VERISPEC_OPERATOR_TOKEN and restart VeriSpec.');
        return;
      }
      if (health?.operator_token_configured && !getOperatorToken()) {
        setSystemInfo(null);
        setTokenPopoverOpen(true);
        setBannerError('Operator token required: configure X-VeriSpec-Operator-Token in Operator Token settings to load workspace data.');
        return;
      }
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
      if (opts?.clearError) {
        setBannerError(null);
      }
    } catch (err: any) {
      const msg = err?.message || 'Failed to connect to local VeriSpec backend.';
      if (/X-VeriSpec-Operator-Token|403/i.test(msg)) {
        setTokenPopoverOpen(true);
      }
      setBannerError(msg);
    }
  }, []);

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

  const activeJobId = activeJob?.job_id || activeJob?.id || null;
  const activeJobState = activeJob?.state || null;
  activeJobIdRef.current = activeJobId;

  useEffect(() => {
    if (!activeJobId || !activeJobState || TERMINAL_JOB_STATES.has(activeJobState)) {
      return;
    }
    let cancelled = false;
    let timerId: number | null = null;
    let failures = 0;

    const scheduleNext = (delayMs: number) => {
      if (cancelled) return;
      timerId = window.setTimeout(pollOnce, delayMs);
    };

    const pollOnce = async () => {
      const targetJobId = activeJobId;
      try {
        const latest: JobRecord = await api.getJob(targetJobId);
        if (cancelled || activeJobIdRef.current !== targetJobId) {
          return;
        }
        failures = 0;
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
          if (r?.test_results?.unit) setUnitResult(r.test_results.unit);
          if (r?.test_results?.mutation) setMutationResult(r.test_results.mutation);
          const sanMap = r?.sanitizers || r?.sanitizer_results || latest.receipt?.sanitizer_results || r?.receipt?.sanitizer_results;
          if (sanMap && typeof sanMap === 'object') {
            const entries = Object.entries(sanMap);
            if (entries.length > 0) {
              const extractStatus = (v: unknown) =>
                typeof v === 'string' ? v : String((v as { status?: unknown })?.status || 'NOT_RUN');
              const statuses = entries.map(([, v]) => extractStatus(v));
              const aggStatus = statuses.includes('SANITIZER_FINDING')
                ? 'SANITIZER_FINDING'
                : statuses.includes('BLOCKED')
                  ? 'BLOCKED'
                  : statuses.includes('PASS')
                    ? 'PASS'
                    : statuses[0];
              setSanitizerResult({
                status: aggStatus,
                sanitizer: entries.map(([k]) => k).join('+'),
                reason: entries.map(([k, v]) => `${k}: ${extractStatus(v)}`).join(' · '),
              });
            }
          }
          if (latest.receipt || r?.receipt) {
            setReceipt(latest.receipt || r?.receipt || null);
            setRightTab('receipt');
          }
          if ((latest.state === 'BLOCKED' || latest.state === 'FAILED' || latest.state === 'CANCELLED') && latest.error) {
            setBannerError(latest.error);
          }
          setDrawerExpanded(true);
          refreshAll();
          return;
        }
        scheduleNext(850);
      } catch (err: any) {
        if (cancelled || activeJobIdRef.current !== targetJobId) {
          return;
        }
        failures += 1;
        setBannerError(err?.message || 'Job polling failed.');
        scheduleNext(Math.min(8000, 850 * 2 ** Math.min(failures, 3)));
      }
    };

    scheduleNext(850);
    return () => {
      cancelled = true;
      if (timerId !== null) {
        window.clearTimeout(timerId);
      }
    };
  }, [activeJobId, activeJobState, refreshAll]);

  const codeLineCount = useMemo(() => Math.max(1, code.split(/\r?\n/).length), [code]);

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

  function applyOperatorToken(nextToken: string) {
    setOperatorToken(nextToken);
    setOperatorTokenInput(nextToken.trim());
    setOperatorTokenActive(Boolean(nextToken.trim()));
    setTokenPopoverOpen(false);
    setBannerError(null);
    setBannerInfo(
      nextToken.trim()
        ? 'Configured runtime X-VeriSpec-Operator-Token in sessionStorage.'
        : 'Cleared runtime operator token.',
    );
    if (nextToken.trim()) {
      void refreshAll({ clearError: true });
    }
  }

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
      handleApiError(err, 'Model toggle failed.');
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
      setSpecIssues([]);
      setCounterfactuals(null);
      setAstResult(null);
      setReceipt(null);
      setSanitizerResult(null);
      setMutationResult(null);
      setOracleResult(null);
      setFaultExpResult(null);
      setVerificationPlan(null);
      setActiveJob(null);
      setProofcraftResult(null);
      setUnitResult(null);
      setRapidcheckResult(null);
      setRapidcheckProperty('');
      setRapidcheckJustification('');
      setRepairResult(null);
      setSelectedEvidenceIds([]);
      setInitialCode(DEFAULT_CPP);
      setCode(DEFAULT_CPP);
      setBannerError(null);
      if (Array.isArray(t.visible_examples) && t.visible_examples.length > 0) {
        setUnitCasesJson(JSON.stringify(t.visible_examples));
      }
      setBannerInfo(`Loaded VeriBench development task ${tid} (evidence selection reset for new task scope).`);
    } catch (err: any) {
      handleApiError(err, 'Could not load task.');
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
      const scopedSelected = selectedEvidenceIds.filter((eid) => {
        const node = evidenceNodes.find((n) => (n.node_id || n.id) === eid);
        return node?.metadata?.specification_id === nextSpec.specification_id;
      });
      setSelectedEvidenceIds(scopedSelected);
      setAstResult(null);
      setReceipt(null);
      setSanitizerResult(null);
      setMutationResult(null);
      setUnitResult(null);
      setRapidcheckResult(null);
      setRepairResult(null);
      setOracleResult(null);
      setFaultExpResult(null);
      setVerificationPlan(null);
      setActiveJob(null);
      setProofcraftResult(null);
      const cf = await api.counterfactuals(nextSpec.specification_id, scopedSelected);
      setCounterfactuals(cf);
      setBannerInfo('Extracted & hashed structured specification (evidence scope reset cleanly).');
    } catch (err: any) {
      handleApiError(err, 'Specification extraction failed.');
    } finally {
      setBusyAction(null);
    }
  }

  function requireReviewerDetails(): boolean {
    if (reviewerName.trim().length < 2 || reviewNote.trim().length < 8) {
      setBannerError(
        'Enter an explicit reviewer name (>= 2 chars) and meaningful decision rationale (>= 8 chars) before validating.',
      );
      return false;
    }
    return true;
  }

  async function handleApproveSpec() {
    if (!spec || !requireReviewerDetails()) return;
    setBannerError(null);
    setBusyAction('validate_spec');
    try {
      const updated = await api.validateSpec(spec.specification_id, reviewerName.trim(), reviewNote.trim());
      setSpec((prev) => (prev ? { ...prev, ...updated } : updated));
      const cf = await api.counterfactuals(spec.specification_id, selectedEvidenceIds);
      setCounterfactuals(cf);
      setBannerInfo('Specification marked VALIDATED by human review.');
    } catch (err: any) {
      handleApiError(err, 'Could not validate specification.');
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
      handleApiError(err, 'Could not create evidence node.');
    } finally {
      setBusyAction(null);
    }
  }

  async function handleValidateEvidenceNode(nodeId: string) {
    if (!requireReviewerDetails()) return;
    setBannerError(null);
    try {
      await api.validateEvidence(nodeId, reviewerName.trim(), reviewNote.trim());
      await refreshAll();
    } catch (err: any) {
      handleApiError(err, 'Evidence validation failed.');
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
      handleApiError(err, 'Job submission failed.');
    } finally {
      setBusyAction(null);
    }
  }

  async function handleVerifySandboxOnly() {
    setBannerError(null);
    setBusyAction('verify_cpp');
    try {
      const rawRes = await api.verifyCpp(code, timeBudget);
      const res = rawRes?.result && typeof rawRes.result === 'object' ? rawRes.result : rawRes;
      setReceipt((prev) =>
        prev
          ? { ...prev, compile_and_run: res, warnings_and_errors: res.stderr || res.stdout || '' }
          : ({
              receipt_id: 'adhoc-sandbox',
              task_id: 'editor',
              created_at: new Date().toISOString(),
              status: res.status,
              scope: rawRes?.scope || res.scope || 'Direct sandbox compilation/execution of editor buffer.',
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
      handleApiError(err, 'Sandbox verification error.');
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
      handleApiError(err, 'AST-Lock check failed.');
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
      handleApiError(err, 'Execution failed.');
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
      handleApiError(err, 'Rollback failed.');
    }
  }

  return {
    theme,
    toggleTheme: () => setTheme((t) => (t === 'dark' ? 'light' : 'dark')),
    operatorTokenInput,
    setOperatorTokenInput,
    operatorTokenActive,
    tokenPopoverOpen,
    setTokenPopoverOpen,
    applyOperatorToken,
    modelStatus,
    systemInfo,
    modelBusy,
    hardwareModal,
    setHardwareModal,
    showRawHw,
    setShowRawHw,
    devTasks,
    selectedTaskId,
    taskPrompt,
    setTaskPrompt,
    fnName,
    setFnName,
    paramTypesText,
    setParamTypesText,
    returnType,
    setReturnType,
    outputContract,
    setOutputContract,
    reviewerName,
    setReviewerName,
    reviewNote,
    setReviewNote,
    temperature,
    setTemperature,
    timeBudget,
    setTimeBudget,
    spec,
    specIssues,
    counterfactuals,
    evidenceNodes,
    relationships,
    selectedEvidenceIds,
    newEvidenceType,
    setNewEvidenceType,
    newEvidenceSource,
    setNewEvidenceSource,
    newEvidenceContent,
    setNewEvidenceContent,
    oracleResult,
    setOracleResult,
    faultExpResult,
    setFaultExpResult,
    centerTab,
    setCenterTab,
    initialCode,
    code,
    setCode,
    codeLineCount,
    astResult,
    repoResult,
    setRepoResult,
    repoQuery,
    setRepoQuery,
    repoContext,
    setRepoContext,
    repairResult,
    unitCasesJson,
    setUnitCasesJson,
    rightTab,
    setRightTab,
    activeJob,
    setActiveJob,
    receipt,
    setReceipt,
    recentReceipts,
    verificationPlan,
    strataCompare,
    setStrataCompare,
    drawerExpanded,
    setDrawerExpanded,
    rapidcheckProperty,
    setRapidcheckProperty,
    rapidcheckJustification,
    setRapidcheckJustification,
    drawerTab,
    setDrawerTab,
    unitResult,
    sanitizerResult,
    setSanitizerResult,
    rapidcheckResult,
    setRapidcheckResult,
    mutationResult,
    setMutationResult,
    proofcraftResult,
    setProofcraftResult,
    veribenchReport,
    oracletrustEval,
    setOracletrustEval,
    busyAction,
    setBusyAction,
    bannerError,
    setBannerError,
    bannerInfo,
    setBannerInfo,
    scopedContract,
    boundContractLabel,
    classifications,
    oracleStatusLabel,
    refreshAll,
    handleToggleModel,
    handleLoadSampleTask,
    handleExtractSpec,
    handleApproveSpec,
    handleAddEvidence,
    handleValidateEvidenceNode,
    handleSubmitPipelineJob,
    handleVerifySandboxOnly,
    handleAstValidate,
    handleRunUnitOrRepair,
    handleRollback,
    handleApiError,
  };
}
