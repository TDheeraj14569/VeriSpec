import type { EvidenceNodeRecord, SpecificationData } from '../types';

export const TERMINAL_JOB_STATES = new Set(['COMPLETED', 'FAILED', 'CANCELLED', 'BLOCKED']);

/** Split a C++ parameter list without breaking nested template `<...>` or function pointer `(...)` commas. */
export function splitTopLevelParams(text: string): string[] {
  const trimmed = (text || '').trim();
  if (!trimmed || trimmed === 'void') return [];
  const params: string[] = [];
  let current = '';
  let angleDepth = 0;
  let parenDepth = 0;
  let bracketDepth = 0;
  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i];
    if (ch === '<') angleDepth += 1;
    else if (ch === '>' && angleDepth > 0) angleDepth -= 1;
    else if (ch === '(') parenDepth += 1;
    else if (ch === ')' && parenDepth > 0) parenDepth -= 1;
    else if (ch === '[') bracketDepth += 1;
    else if (ch === ']' && bracketDepth > 0) bracketDepth -= 1;
    else if (ch === ',' && angleDepth === 0 && parenDepth === 0 && bracketDepth === 0) {
      if (current.trim()) params.push(current.trim());
      current = '';
      continue;
    }
    current += ch;
  }
  if (current.trim()) params.push(current.trim());
  return params;
}

export type UnitCasesParseResult =
  | { ok: true; cases: Array<{ case_id: string; arguments: unknown[]; expected: unknown }> }
  | { ok: false; error: string };

/** Strictly validate unit test cases JSON before submitting to backend TestOracle/Job/Repair endpoints. */
export function parseUnitCases(
  raw: string,
  options: { allowEmpty?: boolean } = {},
): UnitCasesParseResult {
  const { allowEmpty = false } = options;
  const trimmed = (raw || '').trim();
  if (!trimmed) {
    return allowEmpty
      ? { ok: true, cases: [] }
      : { ok: false, error: 'Unit test cases JSON cannot be empty.' };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch (err: any) {
    return { ok: false, error: `Invalid Unit Cases JSON syntax: ${err?.message || 'parse failed'}` };
  }
  if (!Array.isArray(parsed)) {
    return { ok: false, error: 'Unit Cases JSON must be a JSON array of test case objects.' };
  }
  if (!allowEmpty && parsed.length === 0) {
    return { ok: false, error: 'Provide at least one unit test case.' };
  }
  for (let idx = 0; idx < parsed.length; idx += 1) {
    const row = parsed[idx];
    if (!row || typeof row !== 'object' || Array.isArray(row)) {
      return { ok: false, error: `Unit case at index ${idx} must be a JSON object.` };
    }
    const obj = row as Record<string, unknown>;
    if (typeof obj.case_id !== 'string' || !obj.case_id.trim()) {
      return { ok: false, error: `Unit case at index ${idx} requires a non-empty string "case_id".` };
    }
    if (!Array.isArray(obj.arguments)) {
      return { ok: false, error: `Unit case "${obj.case_id}" requires an array "arguments".` };
    }
    if (!Object.prototype.hasOwnProperty.call(obj, 'expected')) {
      return { ok: false, error: `Unit case "${obj.case_id}" is missing an "expected" value.` };
    }
  }
  return { ok: true, cases: parsed as Array<{ case_id: string; arguments: unknown[]; expected: unknown }> };
}

/** Locate ONLY a validated human-reviewed CONTRACT strictly bound to the target specification & function. */
export function findScopedContract(
  evidenceNodes: EvidenceNodeRecord[],
  spec: SpecificationData | null,
  fallbackFnName?: string,
): EvidenceNodeRecord | null {
  if (!spec?.specification_id) return null;
  const targetSpecId = spec.specification_id.trim();
  const targetFn = (spec.function_name || fallbackFnName || '').trim().toLowerCase();
  if (!targetFn) return null;

  return (
    evidenceNodes.find((n) => {
      if (n.node_type !== 'CONTRACT' || n.validation_state !== 'VALIDATED' || n.origin !== 'human_review') {
        return false;
      }
      const meta = n.metadata || {};
      const evSpec = String(meta.specification_id || '').trim();
      const evFn = String(meta.function_name || '').trim().toLowerCase();
      const hasAuth =
        (Array.isArray(meta.approved_assumptions) && meta.approved_assumptions.length > 0) ||
        (meta.approved_array_bounds && typeof meta.approved_array_bounds === 'object' && Object.keys(meta.approved_array_bounds).length > 0);
      return evSpec === targetSpecId && evFn === targetFn && Boolean(hasAuth);
    }) ?? null
  );
}
