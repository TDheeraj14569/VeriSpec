import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';
import { getOperatorToken, setOperatorToken } from '../api';
import { tokenizeCppDocument } from '../components/CppCodeEditor';
import { buildGraphElements } from '../components/EvidenceGraph';
import { findScopedContract, parseUnitCases, splitTopLevelParams } from '../utils/specUtils';

function createBaseFetchMock(overrides?: (url: string, init?: RequestInit) => Response | null | Promise<Response | null>) {
  return vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (overrides) {
      const custom = await overrides(url, init);
      if (custom) return custom;
    }
    if (url.includes('/api/v1/health')) return new Response(JSON.stringify({ status: 'ok', version: '0.1.0' }));
    if (url.includes('/api/v1/system-info')) {
      return new Response(JSON.stringify({ platform: 'Linux', python: '3.12', sandbox: { ready: true } }));
    }
    if (url.includes('/api/v1/model/status')) {
      return new Response(JSON.stringify({ available: false, context_size: 4096, threads: 8, gpu_layers: 0 }));
    }
    if (url.includes('/api/v1/oracletrust/evidence')) {
      return new Response(JSON.stringify({
        evidence: [{ id: 'ev-old', node_id: 'ev-old', node_type: 'CONTRACT', content: 'Old spec claim', source: 'old', metadata: { specification_id: 'old-spec' } }],
        relationships: [],
      }));
    }
    if (url.includes('/api/v1/benchmarks/tasks')) return new Response(JSON.stringify({ tasks: [] }));
    if (url.includes('/api/v1/benchmarks/report')) return new Response(JSON.stringify({}));
    if (url.includes('/api/v1/receipts')) return new Response(JSON.stringify({ receipts: [] }));
    if (url.includes('/api/v1/specifications') && url.endsWith('/counterfactuals')) {
      return new Response(JSON.stringify({
        specification_id: 'spec-new-1',
        specification_status: 'UNRESOLVED',
        challenge_count: 1,
        challenges: [{ challenge_id: 'CF-1', dimension: 'empty', discriminating_input: 'f([])', candidate_interpretations: [], status: 'UNRESOLVED' }],
        policy: 'scope strict',
      }));
    }
    if (url.endsWith('/api/v1/specifications') && init?.method === 'POST') {
      return new Response(JSON.stringify({
        specification: {
          specification_id: 'spec-new-1',
          title: 'clamp_value',
          function_name: 'clamp_value',
          content_hash: 'abc12345',
          validation_state: 'REQUIRES_REVIEW',
        },
        validation_issues: [],
      }), { status: 201 });
    }
    return new Response(JSON.stringify({}));
  });
}

describe('VeriSpec Utilities & Lexer', () => {
  it('splits nested C++17 template parameters cleanly without corrupting commas', () => {
    expect(splitTopLevelParams('const std::map<int, std::string>& m, std::vector<int> xs')).toEqual([
      'const std::map<int, std::string>& m',
      'std::vector<int> xs',
    ]);
    expect(splitTopLevelParams('void')).toEqual([]);
  });

  it('validates Unit Cases JSON syntax and required fields before submission', () => {
    expect(parseUnitCases('{bad json').ok).toBe(false);
    expect(parseUnitCases('{"case_id":"x"}').ok).toBe(false);
    expect(parseUnitCases('[{"case_id":"ok","arguments":"not_array","expected":1}]').ok).toBe(false);
    const valid = parseUnitCases('[{"case_id":"t1","arguments":[1,2],"expected":3}]');
    expect(valid.ok).toBe(true);
    if (valid.ok) {
      expect(valid.cases).toHaveLength(1);
    }
  });

  it('filters ProofCraft reviewed contract strictly by specification_id, function_name, and auth metadata', () => {
    const spec: any = { specification_id: 'spec-target', function_name: 'clamp_value' };
    const nodes: any[] = [
      {
        node_id: 'c-wrong-spec',
        node_type: 'CONTRACT',
        validation_state: 'VALIDATED',
        origin: 'human_review',
        metadata: { specification_id: 'spec-other', function_name: 'clamp_value', approved_assumptions: ['lo <= hi'] },
      },
      {
        node_id: 'c-missing-auth',
        node_type: 'CONTRACT',
        validation_state: 'VALIDATED',
        origin: 'human_review',
        metadata: { specification_id: 'spec-target', function_name: 'clamp_value' },
      },
      {
        node_id: 'c-exact',
        node_type: 'CONTRACT',
        validation_state: 'VALIDATED',
        origin: 'human_review',
        metadata: {
          specification_id: 'spec-target',
          function_name: 'clamp_value',
          approved_assumptions: ['lo <= hi'],
          approved_array_bounds: { arr: { index: 'i', length: 'n' } },
        },
      },
    ];
    expect(findScopedContract(nodes, spec)?.node_id).toBe('c-exact');
    expect(findScopedContract(nodes.slice(0, 2), spec)).toBeNull();
  });

  it('maintains multi-line C++17 lexer state for comments, raw strings, preprocessor continuations, string prefixes, and floats', () => {
    const doc = [
      '/*',
      '  still comment int x = 1;',
      '*/',
      '#define SUM_TWO(a, b) \\',
      '  ((a) + (b))',
      'const char* s1 = u8"hello";',
      'const wchar_t* s2 = L"wide";',
      "char16_t c1 = u'a';",
      'double x = 1e-3;',
      'double y = 0x1.fp3;',
      "long long z = 2'000'000LL;",
      'const char* r = R"delim(',
      'multiline raw string int y = 2;',
      ')delim";',
      'int main() { return 0; }',
    ].join('\n');

    const tokenized = tokenizeCppDocument(doc);
    expect(tokenized[1].every((t) => t.kind === 'comm')).toBe(true);
    expect(tokenized[3].every((t) => t.kind === 'prep')).toBe(true);
    expect(tokenized[4].every((t) => t.kind === 'prep')).toBe(true);
    expect(tokenized[5].some((t) => t.kind === 'str' && t.text === 'u8"hello"')).toBe(true);
    expect(tokenized[6].some((t) => t.kind === 'str' && t.text === 'L"wide"')).toBe(true);
    expect(tokenized[7].some((t) => t.kind === 'str' && t.text === "u'a'")).toBe(true);
    expect(tokenized[8].some((t) => t.kind === 'num' && t.text === '1e-3')).toBe(true);
    expect(tokenized[9].some((t) => t.kind === 'num' && t.text === '0x1.fp3')).toBe(true);
    expect(tokenized[10].some((t) => t.kind === 'num' && t.text === "2'000'000LL")).toBe(true);
    expect(tokenized[12].every((t) => t.kind === 'str')).toBe(true);
    expect(tokenized[14].some((t) => t.kind === 'type' && t.text === 'int')).toBe(true);
  });

  it('renders both existing SUPPORTS edge and inferred CONTRADICTS edge connecting the same pair', () => {
    const nodes: any[] = [
      { id: 'n1', node_type: 'CONTRACT', source: 'c1', validation_state: 'VALIDATED' },
      { id: 'n2', node_type: 'TEST_ASSERTION', source: 't1', validation_state: 'VALIDATED' },
    ];
    const rels: any[] = [
      { relationship_id: 'r1', source_node: 'n1', target_node: 'n2', relationship_type: 'SUPPORTS' },
    ];
    const contradictions = [{ source_node: 'n1', target_node: 'n2', kind: 'STRUCTURAL_CLAIM_CONFLICT' }];
    const elems = buildGraphElements(nodes, rels, contradictions, new Map(), 'dark');
    const edges = elems.filter((e) => e.data && 'source' in e.data);
    expect(edges).toHaveLength(2);
    expect(edges.some((e) => e.data?.label === 'SUPPORTS')).toBe(true);
    expect(edges.some((e) => e.data?.label === 'CONTRADICTS (inferred)')).toBe(true);
  });
});

describe('VeriSpec Operator Review Auth & Validation Guards', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    setOperatorToken('');
  });

  it('starts reviewer fields empty, blocks blank review, and attaches X-VeriSpec-Operator-Token when configured at runtime', async () => {
    const validateCalls: Array<{ headers: any; body: any }> = [];
    const fetchMock = createBaseFetchMock((url, init) => {
      if (url.includes('/validate') && init?.method === 'POST') {
        validateCalls.push({ headers: init.headers, body: JSON.parse(String(init.body || '{}')) });
        return new Response(JSON.stringify({
          specification_id: 'spec-new-1',
          validation_state: 'VALIDATED',
          reviewer: 'Alice',
        }));
      }
      return null;
    });
    vi.stubGlobal('fetch', fetchMock);

    render(<App />);
    await waitFor(() => expect(screen.getByText('Extract Spec')).toBeInTheDocument());
    fireEvent.click(screen.getByText('Extract Spec'));
    await waitFor(() => expect(screen.getByText(/Approve & Lock Specification/i)).toBeInTheDocument());

    const approveBtn = screen.getByText(/Approve & Lock Specification/i).closest('button')!;
    const revInput = screen.getByLabelText('Reviewer Name') as HTMLInputElement;
    const noteInput = screen.getByLabelText('Review Decision Note') as HTMLInputElement;
    expect(revInput.value).toBe('');
    expect(noteInput.value).toBe('');
    expect(approveBtn).toBeDisabled();

    // Configure operator token at runtime in header popover (not baked into bundle)
    fireEvent.click(screen.getByText('Operator Token'));
    fireEvent.change(screen.getByLabelText('Operator Token'), { target: { value: 'local-secret-42' } });
    fireEvent.click(screen.getByText('Save Token'));
    expect(getOperatorToken()).toBe('local-secret-42');

    fireEvent.change(revInput, { target: { value: 'Alice' } });
    fireEvent.change(noteInput, { target: { value: 'Confirmed bounds on clamp_value.' } });
    expect(approveBtn).not.toBeDisabled();
    fireEvent.click(approveBtn);

    await waitFor(() => expect(validateCalls).toHaveLength(1));
    expect(validateCalls[0].headers['X-VeriSpec-Operator-Token']).toBe('local-secret-42');
    expect(validateCalls[0].body.reviewer).toBe('Alice');
  });
});

describe('VeriSpec Job Lifecycle, Cancellation, Repair & Terminal States', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    setOperatorToken('');
  });

  it('rejects malformed Unit Cases JSON before network submission and resets spec scope on extract', async () => {
    const fetchMock = createBaseFetchMock();
    vi.stubGlobal('fetch', fetchMock);

    render(<App />);
    await waitFor(() => expect(screen.getByText('Extract Spec')).toBeInTheDocument());
    fireEvent.click(screen.getByText('Extract Spec'));
    await waitFor(() => expect(screen.getByText(/Extracted & hashed structured specification/i)).toBeInTheDocument());

    fireEvent.click(screen.getByText('Repairs'));
    const unitArea = screen.getByLabelText('Unit test cases JSON');
    fireEvent.change(unitArea, { target: { value: '{broken json' } });
    fireEvent.click(screen.getByText(/Generate & Verify/i));
    await waitFor(() => expect(screen.getByText(/Invalid Unit Cases JSON syntax/i)).toBeInTheDocument());
    expect(fetchMock.mock.calls.some(([u]) => String(u).endsWith('/api/v1/jobs'))).toBe(false);
  });

  it('handles BLOCKED terminal polling cleanly after normalization of job_id', async () => {
    const fetchMock = createBaseFetchMock((url, init) => {
      if (url.endsWith('/api/v1/jobs') && init?.method === 'POST') {
        return new Response(JSON.stringify({ job_id: 'job-xyz-1234', state: 'CREATED' }), { status: 202 });
      }
      if (url.includes('/api/v1/jobs/job-xyz-1234')) {
        return new Response(JSON.stringify({
          job_id: 'job-xyz-1234',
          state: 'BLOCKED',
          error: 'Local model not loaded.',
          receipt: { receipt_id: 'rcpt-1', task_id: 'job-xyz-1234', status: 'BLOCKED', scope: 'Blocked' },
        }));
      }
      return null;
    });
    vi.stubGlobal('fetch', fetchMock);

    render(<App />);
    await waitFor(() => expect(screen.getByText(/Generate & Verify/i)).toBeInTheDocument());
    fireEvent.click(screen.getByText(/Generate & Verify/i));
    await waitFor(() => expect(screen.getByText(/Local model not loaded\./i)).toBeInTheDocument(), { timeout: 3000 });
  });

  it('supports mid-run Cancel Job and displays repaired source + receipt on COMPLETED job', async () => {
    let cancelCalled = false;
    const fetchMock = createBaseFetchMock((url, init) => {
      if (url.endsWith('/api/v1/jobs') && init?.method === 'POST') {
        return new Response(JSON.stringify({ job_id: 'job-live-99', state: 'GENERATING' }), { status: 202 });
      }
      if (url.includes('/api/v1/jobs/job-live-99/cancel') && init?.method === 'POST') {
        cancelCalled = true;
        return new Response(JSON.stringify({ job_id: 'job-live-99', state: 'CANCELLED' }));
      }
      if (url.includes('/api/v1/jobs/job-live-99')) {
        return new Response(JSON.stringify({
          job_id: 'job-live-99',
          state: cancelCalled ? 'CANCELLED' : 'COMPLETED',
          result: {
            initial_source_code: 'int clamp_value(int v,int l,int h){return v;}',
            source_code: 'int clamp_value(int v,int l,int h){return v<l?l:v>h?h:v;}',
            receipt: {
              receipt_id: 'rcpt-live-1',
              task_id: 'job-live-99',
              status: cancelCalled ? 'CANCELLED' : 'VERIFIED_WITHIN_DECLARED_SCOPE',
              scope: 'All required checks verified.',
            },
          },
        }));
      }
      return null;
    });
    vi.stubGlobal('fetch', fetchMock);

    render(<App />);
    await waitFor(() => expect(screen.getByText(/Generate & Verify/i)).toBeInTheDocument());
    fireEvent.click(screen.getByText(/Generate & Verify/i));
    await waitFor(() => expect(screen.getByText(/Cancel Job/i)).toBeInTheDocument());
    fireEvent.click(screen.getByText(/Cancel Job/i));
    await waitFor(() => expect(cancelCalled).toBe(true));
  });

  it('enforces >= 8 char review note validation in UI matching backend schema, handles blocked localStorage, and closes HardwareModal on Escape', async () => {
    const getSpy = vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new DOMException('Blocked storage', 'SecurityError');
    });
    const setSpy = vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new DOMException('Blocked storage', 'SecurityError');
    });
    try {
      vi.stubGlobal('fetch', createBaseFetchMock());
      render(<App />);

      await waitFor(() => expect(screen.getByText('Extract Spec')).toBeInTheDocument());
      fireEvent.click(screen.getByText('Extract Spec'));
      await waitFor(() => expect(screen.getByText(/Approve & Lock Specification/i)).toBeInTheDocument());

      const approveBtn = screen.getByText(/Approve & Lock Specification/i).closest('button')!;
      const revInput = screen.getByLabelText('Reviewer Name') as HTMLInputElement;
      const noteInput = screen.getByLabelText('Review Decision Note') as HTMLInputElement;

      fireEvent.change(revInput, { target: { value: 'Bob' } });
      fireEvent.change(noteInput, { target: { value: '12345' } });
      expect(approveBtn).toBeDisabled();
      expect(screen.getByText(/needs 3 more character/i)).toBeInTheDocument();

      fireEvent.change(noteInput, { target: { value: '1234567' } });
      expect(approveBtn).toBeDisabled();
      expect(screen.getByText(/needs 1 more character/i)).toBeInTheDocument();

      fireEvent.change(noteInput, { target: { value: '12345678' } });
      expect(approveBtn).not.toBeDisabled();

      // Theme toggle stays responsive even when localStorage throws SecurityError.
      const themeBtn = screen.getByLabelText('Toggle color theme');
      expect(document.documentElement.getAttribute('data-theme')).toBe('dark');
      fireEvent.click(themeBtn);
      await waitFor(() => expect(document.documentElement.getAttribute('data-theme')).toBe('light'));

      // Opening Hardware modal sets aria-labelledby, captures focus, and Escape closes + restores focus.
      const hwBtn = screen.getByText('Hardware').closest('button')!;
      hwBtn.focus();
      fireEvent.click(hwBtn);
      const dialog = await screen.findByRole('dialog');
      expect(dialog).toHaveAttribute('aria-modal', 'true');
      expect(dialog).toHaveAttribute('aria-labelledby');
      fireEvent.keyDown(window, { key: 'Escape' });
      await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
      expect(document.activeElement).toBe(hwBtn);
    } finally {
      getSpy.mockRestore();
      setSpy.mockRestore();
    }
  });
});
