import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';
import { setOperatorToken } from '../api';

function buildFetchMock(
  overrides?: (url: string, init?: RequestInit) => Response | null | Promise<Response | null>,
) {
  return vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (overrides) {
      const custom = await overrides(url, init);
      if (custom) return custom;
    }
    if (url.includes('/api/v1/health')) {
      return new Response(JSON.stringify({ status: 'ok', version: '0.1.0' }));
    }
    if (url.includes('/api/v1/system-info')) {
      return new Response(JSON.stringify({ platform: 'Linux', python: '3.12', sandbox: { ready: true } }));
    }
    if (url.includes('/api/v1/model/status')) {
      return new Response(JSON.stringify({ available: false, context_size: 4096, threads: 8, gpu_layers: 0 }));
    }
    if (url.includes('/api/v1/oracletrust/evidence')) {
      return new Response(JSON.stringify({ evidence: [], relationships: [] }));
    }
    if (url.includes('/api/v1/benchmarks/tasks')) {
      return new Response(JSON.stringify({ tasks: [] }));
    }
    if (url.includes('/api/v1/benchmarks/report')) {
      return new Response(JSON.stringify({}));
    }
    if (url.includes('/api/v1/receipts')) {
      return new Response(JSON.stringify({ receipts: [] }));
    }
    if (url.includes('/api/v1/specifications') && url.endsWith('/counterfactuals')) {
      return new Response(JSON.stringify({
        specification_id: 'spec-rc-1',
        specification_status: 'UNRESOLVED',
        challenge_count: 0,
        challenges: [],
        policy: 'scope strict',
      }));
    }
    if (url.endsWith('/api/v1/specifications') && init?.method === 'POST') {
      return new Response(JSON.stringify({
        specification: {
          specification_id: 'spec-rc-1',
          title: 'clamp_value',
          function_name: 'clamp_value',
          content_hash: 'hash-rc-1',
          validation_state: 'VALIDATED',
        },
        validation_issues: [],
      }), { status: 201 });
    }
    return new Response(JSON.stringify({}));
  });
}

describe('VeriSpec Frontend Audit & Bug Regressions', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    setOperatorToken('');
  });

  it('requires reviewed RapidCheck property expression + justification instead of hardcoded tautology', async () => {
    let rcPayload: any = null;
    const fetchMock = buildFetchMock((url, init) => {
      if (url.endsWith('/api/v1/testoracle/rapidcheck') && init?.method === 'POST') {
        rcPayload = JSON.parse(String(init.body || '{}'));
        return new Response(JSON.stringify({ status: 'PASS', passed: 100, failed: 0 }), { status: 201 });
      }
      return null;
    });
    vi.stubGlobal('fetch', fetchMock);

    render(<App />);
    await waitFor(() => expect(screen.getByText('Extract Spec')).toBeInTheDocument());
    fireEvent.click(screen.getByText('Extract Spec'));
    await waitFor(() => expect(screen.getByText(/Extracted & hashed structured specification/i)).toBeInTheDocument());

    fireEvent.click(screen.getByText('TestOracle & Sanitizers'));
    const rcBtn = screen.getByText('Run RapidCheck C++17').closest('button')!;
    expect(rcBtn).toBeDisabled();

    const propInput = screen.getByLabelText('RapidCheck Property Expression') as HTMLInputElement;
    const justInput = screen.getByLabelText('RapidCheck Property Justification') as HTMLInputElement;
    expect(propInput.placeholder).not.toContain('&&');
    expect(propInput.placeholder).toMatch(/arg\d|result/);

    fireEvent.change(propInput, { target: { value: 'result >= arg0 && result < 10' } });
    fireEvent.change(justInput, { target: { value: 'Spec invariant' } });
    fireEvent.click(rcBtn);
    await waitFor(() =>
      expect(screen.getByText(/Python Boolean keywords \(and, or, not\)/i)).toBeInTheDocument(),
    );
    expect(rcPayload).toBeNull();

    fireEvent.change(propInput, { target: { value: 'result >= arg1 and result <= arg2' } });
    expect(rcBtn).not.toBeDisabled();

    fireEvent.click(rcBtn);
    await waitFor(() => expect(rcPayload).not.toBeNull());
    expect(rcPayload.property_expression).toBe('result >= arg1 and result <= arg2');
    expect(rcPayload.expected_specification_hash).toBeTruthy();
    expect(rcPayload.justification).toBe('Spec invariant');
  });

  it('renders Mut: N/A instead of 0% when mutation_score is null (zero valid mutants)', async () => {
    const fetchMock = buildFetchMock((url, init) => {
      if (url.endsWith('/api/v1/testoracle/mutation') && init?.method === 'POST') {
        return new Response(JSON.stringify({
          status: 'NO_VALID_MUTANTS',
          killed: 0,
          survived: 0,
          total_mutants: 0,
          mutation_score: null,
        }), { status: 201 });
      }
      return null;
    });
    vi.stubGlobal('fetch', fetchMock);

    render(<App />);
    await waitFor(() => expect(screen.getByText('Extract Spec')).toBeInTheDocument());
    fireEvent.click(screen.getByText('Extract Spec'));
    await waitFor(() => expect(screen.getByText(/Extracted & hashed structured specification/i)).toBeInTheDocument());

    fireEvent.click(screen.getByText('TestOracle & Sanitizers'));
    fireEvent.click(screen.getByText('6-Op Mutation Score'));
    await waitFor(() => expect(screen.getByText('Mut: N/A')).toBeInTheDocument());
    expect(screen.queryByText('Mut: 0%')).not.toBeInTheDocument();
  });

  it('computes real Fault Probe recall and OracleTrust precision dynamically (and N/A on 0 denominator)', async () => {
    let reportMode: 'non_zero' | 'zero_denom' = 'non_zero';
    const fetchMock = buildFetchMock((url, init) => {
      if (url.includes('/api/v1/benchmarks/report')) {
        if (reportMode === 'zero_denom') {
          return new Response(JSON.stringify({
            task_count: 20,
            splits: ['dev'],
            configurations: [
              {
                configuration: 'G_complete_system',
                first_attempt_compilation_rate: 0.9,
                first_attempt_hidden_test_correctness: 0.85,
                post_repair_correctness: 0.9,
                post_repair_passed: 18,
                task_count: 20,
                false_acceptance_rate: 0.0,
                false_accepts_count: 0,
                fault_probe_tp: 0,
                fault_probe_fn: 0,
                median_latency_seconds: 1.0,
                p95_latency_seconds: 2,
              },
            ],
          }));
        }
        return new Response(JSON.stringify({
          task_count: 20,
          splits: ['dev'],
          configurations: [
            {
              configuration: 'G_complete_system',
              first_attempt_compilation_rate: 0.9,
              first_attempt_hidden_test_correctness: 0.85,
              post_repair_correctness: 0.95,
              post_repair_passed: 19,
              task_count: 20,
              false_acceptance_rate: 0.05,
              false_accepts_count: 1,
              fault_probe_tp: 6,
              fault_probe_fn: 2,
              fault_contaminating_test_detection_precision: 1.0,
              fault_contaminating_test_detection_recall: 0.75,
              median_latency_seconds: 1.2,
              p95_latency_seconds: 4,
            },
          ],
          strataroute_evaluation: {
            strategies: [
              { strategy: 'strataroute_adaptive', defects_detected: 5, total_cases: 6, actual_wall_seconds: 2.5 },
            ],
          },
        }));
      }
      if (url.endsWith('/api/v1/oracletrust/evaluate') && init?.method === 'POST') {
        return new Response(JSON.stringify({
          baselines: [
            {
              baseline: 'oracletrust_complete',
              exact_accuracy: 0.88,
              exact_matches: 44,
              total_scenarios: 50,
              fault_contamination_detection: { precision: 0.8, f1: 0.82 },
              false_acceptance_rate: 0.04,
            },
          ],
        }));
      }
      return null;
    });
    vi.stubGlobal('fetch', fetchMock);

    const view = render(<App />);
    await waitFor(() => expect(screen.getByText('VeriBench & Baselines')).toBeInTheDocument());
    fireEvent.click(screen.getByText('VeriBench & Baselines'));

    expect(await screen.findByText('75.0%')).toBeInTheDocument();
    expect(screen.getByText(/6\/8 caught/i)).toBeInTheDocument();
    expect(screen.getByText(/19\/20 passed · 1 false accept/i)).toBeInTheDocument();
    expect(screen.queryByText('100.0%')).not.toBeInTheDocument();
    expect(screen.queryByText(/0 regressions/i)).not.toBeInTheDocument();

    fireEvent.click(screen.getByText('Run OracleTrust 50-Scenario Eval'));
    expect(await screen.findByText(/44\/50 exact · 80.0% prec/i)).toBeInTheDocument();

    view.unmount();
    reportMode = 'zero_denom';
    render(<App />);
    await waitFor(() => expect(screen.getByText('VeriBench & Baselines')).toBeInTheDocument());
    fireEvent.click(screen.getByText('VeriBench & Baselines'));
    expect(await screen.findByText(/0\/0 probes/i)).toBeInTheDocument();
  });

  it('uses api.getReceipt with operator token and surfaces HTTP errors instead of crashing', async () => {
    setOperatorToken('token-xyz-99');
    const receiptHeaders: Array<any> = [];
    const fetchMock = buildFetchMock((url, init) => {
      if (url.endsWith('/api/v1/receipts')) {
        return new Response(JSON.stringify({
          receipts: [{ receipt_id: 'rcpt-deadbeef-1', task_id: 'job-1', status: 'VERIFIED_WITHIN_DECLARED_SCOPE', created_at: '2026-12-19' }],
        }));
      }
      if (url.includes('/api/v1/receipts/rcpt-deadbeef-1')) {
        receiptHeaders.push(init?.headers);
        return new Response(JSON.stringify({ detail: 'Receipt signature corrupted' }), { status: 404 });
      }
      return null;
    });
    vi.stubGlobal('fetch', fetchMock);

    render(<App />);
    const tabBtns = await screen.findAllByRole('button', { name: /ProofReceipt/i });
    const receiptTab = tabBtns.find((el) => el.classList.contains('tab-btn')) || tabBtns[tabBtns.length - 1];
    fireEvent.click(receiptTab);
    const recBtn = await screen.findByText('rcpt-dea');
    fireEvent.click(recBtn);

    await waitFor(() => expect(screen.getByText(/Receipt signature corrupted/i)).toBeInTheDocument());
    expect(receiptHeaders).toHaveLength(1);
    expect(receiptHeaders[0]['X-VeriSpec-Operator-Token']).toBe('token-xyz-99');
  });

  it('prevents stale delayed job poll from overwriting a newer active job', async () => {
    let jobCalls = 0;
    let job1PollStarted = false;
    let resolveSlowJob1!: (res: Response) => void;
    const slowJob1Promise = new Promise<Response>((resolve) => {
      resolveSlowJob1 = resolve;
    });

    const fetchMock = buildFetchMock((url, init) => {
      if (url.endsWith('/api/v1/jobs') && init?.method === 'POST') {
        jobCalls += 1;
        const jid = jobCalls === 1 ? 'job-first' : 'job-second';
        return new Response(JSON.stringify({ job_id: jid, state: 'GENERATING' }), { status: 202 });
      }
      if (url.includes('/api/v1/jobs/job-first')) {
        job1PollStarted = true;
        return slowJob1Promise;
      }
      if (url.includes('/api/v1/jobs/job-second')) {
        return new Response(JSON.stringify({
          job_id: 'job-second',
          state: 'COMPLETED',
          result: {
            source_code: '// job-second-win\nint f() { return 2; }',
            receipt: { receipt_id: 'rcpt-2', task_id: 'job-second', status: 'PASSED', scope: 'job-2' },
          },
        }));
      }
      return null;
    });
    vi.stubGlobal('fetch', fetchMock);

    render(<App />);
    await waitFor(() => expect(screen.getByText(/Generate & Verify/i)).toBeInTheDocument());

    fireEvent.click(screen.getByText(/Generate & Verify/i));
    await waitFor(() => expect(job1PollStarted).toBe(true), { timeout: 2500 });

    // Switch to job-second while job-first getJob() request is still in-flight!
    fireEvent.click(screen.getByText(/Generate & Verify/i));
    await waitFor(() => expect(screen.getAllByText(/rcpt-2/i).length).toBeGreaterThan(0), { timeout: 2500 });

    // Resolving old job-first poll AFTER switching to job-second must NOT overwrite state
    resolveSlowJob1(new Response(JSON.stringify({
      job_id: 'job-first',
      state: 'FAILED',
      error: 'STALE_JOB_ERROR',
      receipt: { receipt_id: 'rcpt-1', task_id: 'job-first', status: 'FAILED', scope: 'stale' },
    })));
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.queryByText(/STALE_JOB_ERROR/i)).not.toBeInTheDocument();
    expect(screen.getAllByText(/rcpt-2/i).length).toBeGreaterThan(0);
  });

  it('defers protected API requests when operator_token_configured is true until token is applied', async () => {
    const calledUrls: string[] = [];
    const fetchMock = buildFetchMock((url) => {
      calledUrls.push(url);
      if (url.includes('/api/v1/health')) {
        return new Response(JSON.stringify({ status: 'ok', version: '0.1.0', operator_token_configured: true }));
      }
      return null;
    });
    vi.stubGlobal('fetch', fetchMock);

    render(<App />);
    await waitFor(() => expect(screen.getByText(/Operator token required/i)).toBeInTheDocument());
    expect(calledUrls.some((u) => u.includes('/api/v1/system-info') || u.includes('/api/v1/receipts'))).toBe(false);

    const tokenInput = screen.getByLabelText('Operator Token') as HTMLInputElement;
    fireEvent.change(tokenInput, { target: { value: 'fresh-op-secret' } });
    fireEvent.click(screen.getByText('Save Token'));
    await waitFor(() =>
      expect(calledUrls.some((u) => u.includes('/api/v1/system-info'))).toBe(true),
    );
  });

  it('shows server misconfiguration error without opening token popover when operator_token_required is true and unconfigured', async () => {
    const calledUrls: string[] = [];
    const fetchMock = buildFetchMock((url) => {
      calledUrls.push(url);
      if (url.includes('/api/v1/health')) {
        return new Response(JSON.stringify({
          status: 'ok',
          version: '0.1.0',
          operator_token_configured: false,
          operator_token_required: true,
        }));
      }
      return null;
    });
    vi.stubGlobal('fetch', fetchMock);

    render(<App />);
    await waitFor(() =>
      expect(screen.getByText(/Server misconfigured: VERISPEC_OPERATOR_TOKEN is required/i)).toBeInTheDocument(),
    );
    expect(screen.queryByLabelText('Operator Token')).not.toBeInTheDocument();
    expect(calledUrls.some((u) => u.includes('/api/v1/system-info') || u.includes('/api/v1/receipts'))).toBe(false);
  });

  it('unwraps POST /api/v1/verification/cpp { result, scope } cleanly for Compile & Run Sandbox', async () => {
    const fetchMock = buildFetchMock((url, init) => {
      if (url.endsWith('/api/v1/verification/cpp') && init?.method === 'POST') {
        return new Response(JSON.stringify({
          scope: 'Standalone C++17 sandbox run.',
          result: {
            status: 'COMPILE_FAILED',
            stderr: 'error: expected semicolon before return',
            stdout: '',
            compiler: 'g++',
            compile_flags: ['-std=c++17', '-Wall'],
          },
        }));
      }
      return null;
    });
    vi.stubGlobal('fetch', fetchMock);

    render(<App />);
    const runBtn = await screen.findByText(/Compile & Run Sandbox/i);
    fireEvent.click(runBtn);

    await waitFor(() => expect(screen.getByText('Status: COMPILE_FAILED')).toBeInTheDocument());
    expect(screen.getByText(/expected semicolon before return/i)).toBeInTheDocument();
  });

  it('renders HardwareModal missing tool states and all 9 backend EvidenceType values in TaskSpecPanel', async () => {
    const fetchMock = buildFetchMock((url) => {
      if (url.includes('/api/v1/system-info')) {
        return new Response(JSON.stringify({
          platform: 'Linux',
          python: '3.12',
          sandbox: { ready: true },
          tools: {
            bwrap: 'bwrap 0.9.0',
            'clang++': null,
            'clang++_configured': '/usr/bin/clang++-18',
            'g++': 'g++ 12.2.0',
            z3: null,
            cmake: null,
          },
        }));
      }
      return null;
    });
    vi.stubGlobal('fetch', fetchMock);

    render(<App />);
    await waitFor(() => expect(screen.getByText('Hardware')).toBeInTheDocument());
    const evSelect = screen.getByLabelText('Evidence Node Type') as HTMLSelectElement;
    const optValues = Array.from(evSelect.options).map((o) => o.value);
    expect(optValues).toContain('REFERENCE_BEHAVIOUR');
    expect(optValues).toContain('IMPLEMENTATION_VERSION');
    expect(optValues).toHaveLength(9);

    fireEvent.click(screen.getByText('Hardware'));
    expect(await screen.findByText('Z3: missing')).toBeInTheDocument();
    expect(screen.getByText('CMake: not on PATH')).toBeInTheDocument();
    expect(screen.getByText('clang++: ready')).toBeInTheDocument();
  });

  it('renders object test_provenance, sanitizer mode, FAILED job error, AST_UNSANDBOXED pill, percentage P/R, and keeps Spec Contract pill read-only', async () => {
    let specPosts = 0;
    const fetchMock = buildFetchMock((url, init) => {
      if (url.endsWith('/api/v1/specifications') && init?.method === 'POST') {
        specPosts += 1;
      }
      if (url.includes('/api/v1/benchmarks/report')) {
        return new Response(JSON.stringify({
          task_count: 20,
          splits: ['validation', 'held_out'],
          configurations: [
            {
              configuration: 'G_complete_system',
              first_attempt_compilation_rate: 0.9,
              first_attempt_hidden_test_correctness: 0.85,
              post_repair_correctness: 0.95,
              post_repair_passed: 19,
              task_count: 20,
              false_acceptance_rate: 0.05,
              false_accepts_count: 1,
              fault_probe_tp: 6,
              fault_probe_fn: 2,
              fault_contaminating_test_detection_precision: 0.85,
              fault_contaminating_test_detection_recall: 0.75,
              median_latency_seconds: 1.2,
              p95_latency_seconds: 4,
            },
          ],
        }));
      }
      if (url.endsWith('/api/v1/ast-lock/validate') && init?.method === 'POST') {
        return new Response(JSON.stringify({
          status: 'PASS',
          sandbox_confined: false,
          execution_mode: 'AST_UNSANDBOXED',
          functions: [{ name: 'clamp_value' }],
          calls: [],
        }));
      }
      if (url.includes('/api/v1/verification/sanitizer') && init?.method === 'POST') {
        return new Response(JSON.stringify({ status: 'PASS', reason: 'No ASan errors found.' }), { status: 201 });
      }
      if (url.endsWith('/api/v1/jobs') && init?.method === 'POST') {
        return new Response(JSON.stringify({ job_id: 'job-failed-1', state: 'GENERATING' }), { status: 202 });
      }
      if (url.includes('/api/v1/jobs/job-failed-1')) {
        return new Response(JSON.stringify({
          job_id: 'job-failed-1',
          state: 'FAILED',
          error: 'Sandbox memory limit exceeded',
          result: {
            test_results: { unit: { status: 'FAILED' } },
            receipt: {
              receipt_id: 'rcpt-obj-1234',
              task_id: 'job-failed-1',
              status: 'FAILED',
              scope: 'bounded verification scope',
              test_provenance: { unit: 'Caller-supplied fixtures' },
              known_limitations: ['Bounded integer domain'],
              executed_checks: ['compile'],
              skipped_checks: ['z3'],
            },
          },
        }));
      }
      return null;
    });
    vi.stubGlobal('fetch', fetchMock);

    render(<App />);
    await waitFor(() => expect(screen.getByText('Extract Spec')).toBeInTheDocument());

    // Clicking 01 Spec Contract pipeline pill must NOT POST a specification row
    fireEvent.click(screen.getByText('Spec Contract'));
    expect(specPosts).toBe(0);

    // VeriBench Precision/Recall displays percentages instead of raw decimals
    fireEvent.click(screen.getByText('VeriBench & Baselines'));
    expect(await screen.findByText('85.0% / 75.0%')).toBeInTheDocument();

    // Drawer toggle bar is keyboard accessible
    expect(document.querySelector('.drawer-bar')).toHaveAttribute('role', 'button');
    expect(document.querySelector('.drawer-bar')).toHaveAttribute('tabindex', '0');

    // Sanitizer button records and shows specific sanitizer mode
    fireEvent.click(screen.getByText('TestOracle & Sanitizers'));
    fireEvent.click(screen.getByText('ASan Check'));
    expect(await screen.findByText('Sanitizer (ASAN)')).toBeInTheDocument();

    // AST-Lock unsandboxed execution displays warning badge
    fireEvent.click(screen.getByText('AST-Lock Check'));
    await waitFor(() => expect(screen.getByText('AST_UNSANDBOXED')).toBeInTheDocument());

    // FAILED job displays error banner, unit status, and object test_provenance map
    fireEvent.click(screen.getByText('Extract Spec'));
    await waitFor(() => expect(screen.getByText(/Extracted & hashed structured specification/i)).toBeInTheDocument());
    fireEvent.click(screen.getByText(/Generate & Verify/i));
    await waitFor(() => expect(screen.getByText(/Sandbox memory limit exceeded/i)).toBeInTheDocument(), { timeout: 2500 });
    expect(screen.getByText('Caller-supplied fixtures')).toBeInTheDocument();
    expect(screen.getByText(/Bounded integer domain/i)).toBeInTheDocument();
  });
});
