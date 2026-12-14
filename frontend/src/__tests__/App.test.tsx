import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';
import { tokenizeCppDocument } from '../components/CppCodeEditor';
import { buildGraphElements } from '../components/EvidenceGraph';
import { findScopedContract, parseUnitCases, splitTopLevelParams } from '../utils/specUtils';

describe('VeriSpec Frontend Utilities & Lexer', () => {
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
    const spec: any = {
      specification_id: 'spec-target',
      function_name: 'clamp_value',
    };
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

  it('maintains multi-line C++17 lexer state for block comments, raw strings, and scientific/hex float literals', () => {
    const doc = [
      '/*',
      '  still comment int x = 1;',
      '*/',
      'double x = 1e-3;',
      'double y = 0x1.fp3;',
      'long long z = 2\'000\'000LL;',
      'const char* r = R"delim(',
      'multiline raw string int y = 2;',
      ')delim";',
      'int main() { return 0; }',
    ].join('\n');

    const tokenized = tokenizeCppDocument(doc);
    // Line 1 (inside block comment) must all be 'comm', NOT 'kw' for `int`.
    expect(tokenized[1].every((t) => t.kind === 'comm')).toBe(true);
    // Line 3: 1e-3 must be a single 'num' token.
    expect(tokenized[3].some((t) => t.kind === 'num' && t.text === '1e-3')).toBe(true);
    // Line 4: 0x1.fp3 must be a single 'num' token.
    expect(tokenized[4].some((t) => t.kind === 'num' && t.text === '0x1.fp3')).toBe(true);
    // Line 5: digit separators + suffix
    expect(tokenized[5].some((t) => t.kind === 'num' && t.text === "2'000'000LL")).toBe(true);
    // Line 7 (inside multiline raw string) must stay 'str'.
    expect(tokenized[7].every((t) => t.kind === 'str')).toBe(true);
    // Line 9 (`int main()`) resumes normal 'type' / 'kw' tokens cleanly!
    expect(tokenized[9].some((t) => t.kind === 'type' && t.text === 'int')).toBe(true);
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

describe('App Workflow & Scope Isolation', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('handles job_id normalization, BLOCKED terminal polling, malformed JSON blocking, and spec scope reset', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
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
          specification: { specification_id: 'spec-new-1', title: 'clamp_value', function_name: 'clamp_value', content_hash: 'abc12345', validation_state: 'REQUIRES_REVIEW' },
          validation_issues: [],
        }), { status: 201 });
      }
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
      return new Response(JSON.stringify({}));
    });
    vi.stubGlobal('fetch', fetchMock);

    render(<App />);
    await waitFor(() => expect(screen.getByText('Extract Spec')).toBeInTheDocument());

    // Extract spec resets evidence selection & scopes counterfactuals.
    fireEvent.click(screen.getByText('Extract Spec'));
    await waitFor(() => expect(screen.getByText(/Extracted & hashed structured specification/i)).toBeInTheDocument());

    // Switch to Repairs tab to access Unit test cases JSON editor and validate malformed JSON rejection.
    fireEvent.click(screen.getByText('Repairs'));
    const unitArea = screen.getByLabelText('Unit test cases JSON');
    fireEvent.change(unitArea, { target: { value: '{broken json' } });
    fireEvent.click(screen.getByText(/Generate & Verify/i));
    await waitFor(() => expect(screen.getByText(/Invalid Unit Cases JSON syntax/i)).toBeInTheDocument());

    // Restore valid JSON and submit -> polls job_id and terminates cleanly on BLOCKED.
    fireEvent.change(unitArea, { target: { value: '[{"case_id":"c1","arguments":[5,0,10],"expected":5}]' } });
    fireEvent.click(screen.getByText(/Generate & Verify/i));
    await waitFor(() => expect(screen.getByText(/Local model not loaded\./i)).toBeInTheDocument(), { timeout: 3000 });
  });
});
