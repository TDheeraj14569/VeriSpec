import { AlertCircle, KeyRound, Square, X } from 'lucide-react';
import { api } from './api';
import { CenterWorkbenchPanel } from './components/CenterWorkbenchPanel';
import { DiagnosticsDrawer } from './components/DiagnosticsDrawer';
import { HardwareModal } from './components/HardwareModal';
import { Header } from './components/Header';
import { RightWorkbenchPanel } from './components/RightWorkbenchPanel';
import { TaskSpecPanel } from './components/TaskSpecPanel';
import { useVeriSpecWorkflow } from './hooks/useVeriSpecWorkflow';
import { parseUnitCases, TERMINAL_JOB_STATES } from './utils/specUtils';

export default function App() {
  const wf = useVeriSpecWorkflow();

  return (
    <div className="app-shell">
      <Header
        theme={wf.theme}
        onToggleTheme={wf.toggleTheme}
        model={wf.modelStatus}
        system={wf.systemInfo}
        oracleStatus={wf.oracleStatusLabel}
        modelBusy={wf.modelBusy}
        onToggleModel={wf.handleToggleModel}
        onOpenHardware={() => wf.setHardwareModal(true)}
        operatorTokenActive={wf.operatorTokenActive}
        onToggleTokenPopover={() => wf.setTokenPopoverOpen((v) => !v)}
      />

      {wf.tokenPopoverOpen && (
        <div
          role="region"
          aria-label="Operator Token Configuration"
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 8,
            padding: '6px 14px',
            background: 'var(--bg-elevated)',
            borderBottom: '1px solid var(--border)',
            fontSize: 12,
            flexWrap: 'wrap',
          }}
        >
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5, fontWeight: 600 }}>
            <KeyRound size={13} color="var(--accent)" />
            X-VeriSpec-Operator-Token
          </span>
          <input
            type="password"
            className="input mono"
            aria-label="Operator Token"
            style={{ width: 260 }}
            value={wf.operatorTokenInput}
            onChange={(e) => wf.setOperatorTokenInput(e.target.value)}
            placeholder="Paste VERISPEC_OPERATOR_TOKEN (sessionStorage only)..."
          />
          <button
            type="button"
            className="btn btn-sm btn-primary"
            onClick={() => wf.applyOperatorToken(wf.operatorTokenInput)}
          >
            Save Token
          </button>
          {wf.operatorTokenActive && (
            <button type="button" className="btn btn-sm btn-danger" onClick={() => wf.applyOperatorToken('')}>
              Clear
            </button>
          )}
          <button type="button" className="btn btn-sm" onClick={() => wf.setTokenPopoverOpen(false)}>
            Close
          </button>
        </div>
      )}

      <section className="pipeline-strip" aria-label="Verification Pipeline Spotlight">
        {[
          {
            idx: '01',
            name: 'Spec Contract',
            sub: wf.spec ? `${wf.spec.validation_state || 'DRAFT'} · ${wf.fnName}` : `Draft · ${wf.fnName || 'C++17'}`,
            tone: wf.spec?.validation_state === 'VALIDATED' ? 'ok' : wf.spec ? 'warn' : '',
            active: false,
            onClick: () => wf.setBannerInfo('Edit the Task & Spec fields on the left panel, then click Extract Spec.'),
          },
          {
            idx: '02',
            name: 'OracleTrust',
            sub: `${wf.oracleStatusLabel === 'BLOCKED_CONTRADICTION' ? 'BLOCKED' : wf.oracleStatusLabel} (${wf.evidenceNodes.length} nodes)`,
            tone: wf.oracleStatusLabel === 'SUPPORTED_CONTEXT' ? 'ok' : wf.oracleStatusLabel === 'BLOCKED_CONTRADICTION' ? 'bad' : 'warn',
            active: wf.rightTab === 'evidence',
            onClick: () => wf.setRightTab('evidence'),
          },
          {
            idx: '03',
            name: 'AST-Lock',
            sub: wf.astResult?.status ? `Semantic: ${wf.astResult.status}` : 'LibTooling + Repo',
            tone:
              wf.astResult?.status === 'PASS' || wf.astResult?.status === 'SIGNATURE_MATCH'
                ? 'ok'
                : wf.astResult?.status === 'UNAVAILABLE'
                  ? 'warn'
                  : wf.astResult?.status
                    ? 'bad'
                    : '',
            active: wf.centerTab === 'ast',
            onClick: () => wf.setCenterTab('ast'),
          },
          {
            idx: '04',
            name: 'TestOracle',
            sub: wf.unitResult?.status
              ? `Unit: ${wf.unitResult.status}`
              : wf.mutationResult
                ? `Mut: ${typeof wf.mutationResult.mutation_score === 'number' ? `${(wf.mutationResult.mutation_score * 100).toFixed(0)}%` : 'N/A'}`
                : 'Unit · RC · Mut',
            tone: wf.unitResult?.status === 'PASS' ? 'ok' : wf.unitResult?.status ? 'bad' : '',
            active: wf.drawerExpanded && wf.drawerTab === 'tests',
            onClick: () => {
              wf.setDrawerTab('tests');
              wf.setDrawerExpanded(true);
            },
          },
          {
            idx: '05',
            name: 'StrataRoute',
            sub: wf.verificationPlan?.plan_status || (wf.strataCompare?.execution_status ? '4 Strategies Ready' : `Budget ${wf.timeBudget}s`),
            tone: wf.strataCompare?.execution_status === 'EXECUTED' ? 'ok' : '',
            active: wf.rightTab === 'plan',
            onClick: () => wf.setRightTab('plan'),
          },
          {
            idx: '06',
            name: 'ProofReceipt',
            sub: wf.receipt ? `${wf.receipt.status} · ${wf.receipt.receipt_id.slice(0, 6)}` : 'SHA-256 Audit Log',
            tone:
              wf.receipt?.status === 'PASSED' ||
              wf.receipt?.status === 'PASS' ||
              wf.receipt?.status === 'VERIFIED' ||
              wf.receipt?.status === 'VERIFIED_WITHIN_DECLARED_SCOPE' ||
              wf.receipt?.status === 'VERIFIED_FOR_SPECIFIED_PROPERTY'
                ? 'ok'
                : wf.receipt?.status === 'FAILED' ||
                    wf.receipt?.status === 'BLOCKED' ||
                    wf.receipt?.status === 'RUN_FAILED' ||
                    wf.receipt?.status === 'COMPILE_FAILED'
                  ? 'bad'
                  : wf.receipt
                    ? 'warn'
                    : '',
            active: wf.rightTab === 'receipt',
            onClick: () => wf.setRightTab('receipt'),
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

      {(wf.bannerError || wf.bannerInfo || (wf.activeJob && !TERMINAL_JOB_STATES.has(wf.activeJob.state))) && (
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            padding: '6px 14px',
            background: wf.bannerError ? 'var(--bad-soft)' : 'var(--accent-soft)',
            borderBottom: '1px solid var(--border)',
            fontSize: 12,
          }}
        >
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
            <AlertCircle size={13} color={wf.bannerError ? 'var(--bad)' : 'var(--accent)'} />
            {wf.bannerError ||
              wf.bannerInfo ||
              `Job ${(wf.activeJob?.job_id || wf.activeJob?.id || '').slice(0, 8)} · ${wf.activeJob?.state} (${wf.activeJob?.progress?.message || 'working'})`}
          </span>
          <div style={{ display: 'flex', gap: 6 }}>
            {wf.activeJob && !TERMINAL_JOB_STATES.has(wf.activeJob.state) && (
              <button
                type="button"
                className="btn btn-sm btn-danger"
                onClick={async () => {
                  const jid = wf.activeJob!.job_id || wf.activeJob!.id;
                  try {
                    const cancelled = await api.cancelJob(jid);
                    const full = cancelled.receipt ? cancelled : await api.getJob(jid);
                    wf.setActiveJob(full);
                    if (full.receipt || full.result?.receipt) {
                      wf.setReceipt(full.receipt || full.result?.receipt || null);
                      wf.setRightTab('receipt');
                    }
                    wf.setBannerInfo(`Cancelled job ${(full.job_id || jid).slice(0, 8)}.`);
                  } catch (err: any) {
                    wf.handleApiError(err, 'Cancel request failed.');
                  }
                }}
              >
                <Square size={11} /> Cancel Job
              </button>
            )}
            {(wf.bannerError || wf.bannerInfo) && (
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  wf.setBannerError(null);
                  wf.setBannerInfo(null);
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
          <TaskSpecPanel
            devTasks={wf.devTasks}
            selectedTaskId={wf.selectedTaskId}
            onSelectTask={wf.handleLoadSampleTask}
            taskPrompt={wf.taskPrompt}
            onChangePrompt={wf.setTaskPrompt}
            fnName={wf.fnName}
            onChangeFnName={wf.setFnName}
            returnType={wf.returnType}
            onChangeReturnType={wf.setReturnType}
            paramTypesText={wf.paramTypesText}
            onChangeParamTypes={wf.setParamTypesText}
            temperature={wf.temperature}
            onChangeTemperature={wf.setTemperature}
            timeBudget={wf.timeBudget}
            onChangeTimeBudget={wf.setTimeBudget}
            outputContract={wf.outputContract}
            onChangeOutputContract={wf.setOutputContract}
            busyAction={wf.busyAction}
            onExtractSpec={wf.handleExtractSpec}
            onSubmitJob={wf.handleSubmitPipelineJob}
            spec={wf.spec}
            specIssues={wf.specIssues}
            reviewerName={wf.reviewerName}
            onChangeReviewerName={wf.setReviewerName}
            reviewNote={wf.reviewNote}
            onChangeReviewNote={wf.setReviewNote}
            onApproveSpec={wf.handleApproveSpec}
            counterfactuals={wf.counterfactuals}
            newEvidenceType={wf.newEvidenceType}
            onChangeNewEvidenceType={wf.setNewEvidenceType}
            newEvidenceSource={wf.newEvidenceSource}
            onChangeNewEvidenceSource={wf.setNewEvidenceSource}
            newEvidenceContent={wf.newEvidenceContent}
            onChangeNewEvidenceContent={wf.setNewEvidenceContent}
            selectedEvidenceCount={wf.selectedEvidenceIds.length}
            onAddEvidence={wf.handleAddEvidence}
          />

          <CenterWorkbenchPanel
            centerTab={wf.centerTab}
            onSelectCenterTab={wf.setCenterTab}
            code={wf.code}
            onChangeCode={wf.setCode}
            initialCode={wf.initialCode}
            codeLineCount={wf.codeLineCount}
            receipt={wf.receipt}
            repairResult={wf.repairResult}
            unitCasesJson={wf.unitCasesJson}
            onChangeUnitCasesJson={wf.setUnitCasesJson}
            astResult={wf.astResult}
            repoResult={wf.repoResult}
            repoQuery={wf.repoQuery}
            onChangeRepoQuery={wf.setRepoQuery}
            repoContext={wf.repoContext}
            busyAction={wf.busyAction}
            onVerifySandbox={wf.handleVerifySandboxOnly}
            onAstValidate={wf.handleAstValidate}
            onRunUnit={() => wf.handleRunUnitOrRepair('unit')}
            onRunRepair={() => wf.handleRunUnitOrRepair('repair')}
            onRollback={wf.handleRollback}
            onIndexRepo={async () => {
              wf.setBannerError(null);
              wf.setBusyAction('repo_index');
              try {
                wf.setRepoResult(await api.indexRepository('.'));
              } catch (err: any) {
                wf.handleApiError(err, 'Repository indexing failed.');
              } finally {
                wf.setBusyAction(null);
              }
            }}
            onSearchRepoContext={async () => {
              if (!wf.repoResult?.repository_id) return;
              wf.setBannerError(null);
              wf.setBusyAction('repo_ctx');
              try {
                wf.setRepoContext(await api.repoContext(wf.repoResult.repository_id, wf.repoQuery || wf.fnName));
              } catch (err: any) {
                wf.handleApiError(err, 'Repository context search failed.');
              } finally {
                wf.setBusyAction(null);
              }
            }}
          />

          <RightWorkbenchPanel
            theme={wf.theme}
            rightTab={wf.rightTab}
            onSelectRightTab={wf.setRightTab}
            onAnalyzeOracleTrust={async () => {
              wf.setBannerError(null);
              wf.setBusyAction('ot_analyze');
              try {
                const res = await api.analyzeOracleTrust(wf.activeJob?.id || 'ui-session', wf.selectedEvidenceIds);
                wf.setOracleResult(res);
              } catch (err: any) {
                wf.handleApiError(err, 'OracleTrust analysis failed.');
              } finally {
                wf.setBusyAction(null);
              }
            }}
            evidenceNodes={wf.evidenceNodes}
            relationships={wf.relationships}
            classifications={wf.classifications}
            oracleResult={wf.oracleResult}
            onValidateNode={wf.handleValidateEvidenceNode}
            onRefresh={wf.refreshAll}
            spec={wf.spec}
            faultExpResult={wf.faultExpResult}
            onRunFaultExperiment={async () => {
              if (!wf.spec) return;
              if (wf.initialCode.trim() === wf.code.trim()) {
                wf.setBannerError('Initial and current source codes are identical; edit code or run repair first.');
                return;
              }
              const parsedCases = parseUnitCases(wf.unitCasesJson);
              if (!parsedCases.ok) {
                wf.setBannerError(parsedCases.error);
                return;
              }
              wf.setBannerError(null);
              wf.setBusyAction('fault_exp');
              try {
                const res = await api.runFaultExperiment({
                  specification_id: wf.spec.specification_id,
                  buggy_source: wf.initialCode,
                  corrected_source: wf.code,
                  cases: parsedCases.cases,
                });
                wf.setFaultExpResult(res);
              } catch (err: any) {
                wf.handleApiError(err, 'Fault-contamination check failed.');
              } finally {
                wf.setBusyAction(null);
              }
            }}
            receipt={wf.receipt}
            recentReceipts={wf.recentReceipts}
            onSelectReceipt={async (id) => {
              wf.setBannerError(null);
              wf.setBusyAction('receipt');
              try {
                const loaded = await api.getReceipt(id);
                wf.setReceipt(loaded);
              } catch (err: any) {
                wf.handleApiError(err, 'Failed to load ProofReceipt.');
              } finally {
                wf.setBusyAction(null);
              }
            }}
            verificationPlan={wf.verificationPlan}
            strataCompare={wf.strataCompare}
            busyAction={wf.busyAction}
            identicalCodes={wf.initialCode.trim() === wf.code.trim()}
            onCompareStrategies={async () => {
              wf.setBannerError(null);
              wf.setBusyAction('strata');
              try {
                wf.setStrataCompare(await api.stratarouteCompare(wf.timeBudget));
              } catch (err: any) {
                wf.handleApiError(err, 'StrataRoute comparison failed.');
              } finally {
                wf.setBusyAction(null);
              }
            }}
          />
        </main>

        <DiagnosticsDrawer
          expanded={wf.drawerExpanded}
          onToggleExpand={() => wf.setDrawerExpanded((v) => !v)}
          tab={wf.drawerTab}
          onSelectTab={wf.setDrawerTab}
          receipt={wf.receipt}
          system={wf.systemInfo}
          unitResult={wf.unitResult}
          sanitizerResult={wf.sanitizerResult}
          rapidcheckResult={wf.rapidcheckResult}
          mutationResult={wf.mutationResult}
          proofcraftResult={wf.proofcraftResult}
          boundContractLabel={wf.boundContractLabel}
          parameterTypes={wf.spec?.parameter_types}
          veribenchReport={wf.veribenchReport}
          oracletrustEval={wf.oracletrustEval}
          busyAction={wf.busyAction}
          rapidcheckProperty={wf.rapidcheckProperty}
          onChangeRapidcheckProperty={wf.setRapidcheckProperty}
          rapidcheckJustification={wf.rapidcheckJustification}
          onChangeRapidcheckJustification={wf.setRapidcheckJustification}
          onRunRapidCheck={async () => {
            if (!wf.spec) {
              wf.setBannerError('Extract and approve a specification before running RapidCheck.');
              return;
            }
            const expr = wf.rapidcheckProperty.trim();
            const just = wf.rapidcheckJustification.trim();
            if (!expr || just.length < 5) {
              wf.setBannerError('Enter a non-empty reviewed property expression and justification (>= 5 chars) before running RapidCheck.');
              return;
            }
            if (/&&|\|\|/.test(expr)) {
              wf.setBannerError('RapidCheck expressions use Python Boolean keywords (and, or, not) and arg0..argN, result — not && or ||.');
              return;
            }
            if (!/\bresult\b/.test(expr)) {
              wf.setBannerError('RapidCheck property expression must reference `result` so it validates observed program output.');
              return;
            }
            wf.setBannerError(null);
            wf.setBusyAction('rc');
            try {
              wf.setRapidcheckResult(
                await api.runRapidCheck(
                  wf.spec.specification_id,
                  wf.code,
                  expr,
                  just,
                  100,
                  42,
                  wf.spec.content_hash,
                ),
              );
              wf.setDrawerTab('tests');
              wf.setDrawerExpanded(true);
            } catch (err: any) {
              wf.handleApiError(err, 'RapidCheck failed.');
            } finally {
              wf.setBusyAction(null);
            }
          }}
          onRunSanitizer={async (mode) => {
            wf.setBusyAction(mode);
            try {
              const res = await api.verifySanitizer(wf.code, mode);
              wf.setSanitizerResult({ ...res, sanitizer: mode });
              wf.setDrawerTab('tests');
              wf.setDrawerExpanded(true);
            } catch (err: any) {
              wf.handleApiError(err, 'Sanitizer run failed.');
            } finally {
              wf.setBusyAction(null);
            }
          }}
          onRunMutation={async () => {
            if (!wf.spec) {
              wf.setBannerError('Extract and approve a specification before running mutation testing.');
              return;
            }
            const parsedCases = parseUnitCases(wf.unitCasesJson);
            if (!parsedCases.ok) {
              wf.setBannerError(parsedCases.error);
              return;
            }
            wf.setBusyAction('mut');
            wf.setBannerError(null);
            try {
              wf.setMutationResult(await api.runMutation(wf.spec.specification_id, wf.code, parsedCases.cases));
              wf.setDrawerTab('tests');
              wf.setDrawerExpanded(true);
            } catch (err: any) {
              wf.handleApiError(err, 'Mutation testing failed.');
            } finally {
              wf.setBusyAction(null);
            }
          }}
          onRunProofCraft={async () => {
            wf.setBusyAction('z3');
            wf.setBannerError(null);
            try {
              const res = wf.scopedContract && wf.spec
                ? await api.runProofCraft({
                    specification_id: wf.spec.specification_id,
                    requirement: wf.outputContract || 'Bounded integer invariant',
                    property_expression: 'x <= hi',
                    variable_names: ['x', 'lo', 'hi'],
                    assumptions: wf.scopedContract.metadata?.approved_assumptions || ['lo <= hi', 'x >= lo', 'x <= hi'],
                    ...(wf.scopedContract.metadata?.approved_array_bounds
                      ? { array_bounds: wf.scopedContract.metadata.approved_array_bounds }
                      : {}),
                    independent_contract_node_id: wf.scopedContract.node_id || wf.scopedContract.id,
                  })
                : await api.runProofCraft({
                    specification_id: wf.spec?.specification_id || null,
                    requirement: 'Mathematical integer successor strictly increases',
                    property_expression: 'x + 1 > x',
                    variable_names: ['x'],
                    assumptions: [],
                  });
              wf.setProofcraftResult(res);
              wf.setDrawerTab('proofcraft');
              wf.setDrawerExpanded(true);
            } catch (err: any) {
              wf.handleApiError(err, 'ProofCraft failed.');
            } finally {
              wf.setBusyAction(null);
            }
          }}
          onRunOracleTrustEval={async () => {
            wf.setBusyAction('ot_eval');
            try {
              wf.setOracletrustEval(await api.evaluateOracleTrustBaselines());
              wf.setDrawerTab('veribench');
              wf.setDrawerExpanded(true);
            } catch (err: any) {
              wf.handleApiError(err, 'OracleTrust evaluation failed.');
            } finally {
              wf.setBusyAction(null);
            }
          }}
        />
      </div>

      <HardwareModal
        open={wf.hardwareModal}
        onClose={() => wf.setHardwareModal(false)}
        showRaw={wf.showRawHw}
        onToggleRaw={() => wf.setShowRawHw((v) => !v)}
        modelStatus={wf.modelStatus}
        systemInfo={wf.systemInfo}
      />
    </div>
  );
}
