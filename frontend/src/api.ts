const OPERATOR_TOKEN_KEY = 'verispec-operator-token';

export function getOperatorToken(): string {
  try {
    return window.sessionStorage.getItem(OPERATOR_TOKEN_KEY) || '';
  } catch {
    return '';
  }
}

export function setOperatorToken(token: string): void {
  try {
    const trimmed = token.trim();
    if (trimmed) {
      window.sessionStorage.setItem(OPERATOR_TOKEN_KEY, trimmed);
    } else {
      window.sessionStorage.removeItem(OPERATOR_TOKEN_KEY);
    }
  } catch {
    // Ignore storage unavailability in constrained browser contexts.
  }
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const token = getOperatorToken();
  const hasBody = init?.body !== undefined && init?.body !== null;
  const headers: Record<string, string> = {
    ...(hasBody ? { 'Content-Type': 'application/json' } : {}),
    ...(token ? { 'X-VeriSpec-Operator-Token': token } : {}),
    ...((init?.headers as Record<string, string> | undefined) ?? {}),
  };
  const response = await fetch(url, {
    ...init,
    headers,
  });
  const text = await response.text();
  let parsed: any = null;
  try {
    parsed = text ? JSON.parse(text) : {};
  } catch {
    parsed = { detail: text };
  }
  if (!response.ok) {
    const detail = typeof parsed === 'string' ? parsed : (parsed?.detail ?? parsed?.error ?? parsed?.message);
    const message = Array.isArray(detail)
      ? detail.map((d: any) => d?.msg || JSON.stringify(d)).join('; ')
      : typeof detail === 'string'
        ? (detail.trim() || `HTTP ${response.status}`)
        : detail
          ? JSON.stringify(detail)
          : `HTTP ${response.status}`;
    throw new Error(message);
  }
  return parsed as T;
}

export const api = {
  health: () => requestJson<any>('/api/v1/health'),
  systemInfo: () => requestJson<any>('/api/v1/system-info'),
  resources: () => requestJson<any>('/api/v1/system/resources'),
  modelStatus: () => requestJson<any>('/api/v1/model/status'),
  loadModel: () => requestJson<any>('/api/v1/model/load', { method: 'POST' }),
  unloadModel: () => requestJson<any>('/api/v1/model/unload', { method: 'POST' }),

  createSpec: (payload: Record<string, unknown>) =>
    requestJson<any>('/api/v1/specifications', { method: 'POST', body: JSON.stringify(payload) }),
  validateSpec: (specId: string, reviewer: string, reviewNote: string) =>
    requestJson<any>(`/api/v1/specifications/${encodeURIComponent(specId)}/validate`, {
      method: 'POST',
      body: JSON.stringify({ reviewer, review_note: reviewNote }),
    }),
  counterfactuals: (specId: string, evidenceIds: string[]) =>
    requestJson<any>(`/api/v1/specifications/${encodeURIComponent(specId)}/counterfactuals`, {
      method: 'POST',
      body: JSON.stringify({ evidence_ids: evidenceIds }),
    }),

  listEvidence: (limit = 100, offset = 0) =>
    requestJson<any>(`/api/v1/oracletrust/evidence?limit=${limit}&offset=${offset}`),
  createEvidence: (payload: Record<string, unknown>) =>
    requestJson<any>('/api/v1/oracletrust/evidence', { method: 'POST', body: JSON.stringify(payload) }),
  validateEvidence: (id: string, reviewer: string, reviewNote: string) =>
    requestJson<any>(`/api/v1/oracletrust/evidence/${encodeURIComponent(id)}/validate`, {
      method: 'POST',
      body: JSON.stringify({ reviewer, review_note: reviewNote }),
    }),
  createRelationship: (payload: Record<string, unknown>) =>
    requestJson<any>('/api/v1/oracletrust/relationships', { method: 'POST', body: JSON.stringify(payload) }),
  validateRelationship: (id: string, reviewer: string, reviewNote: string) =>
    requestJson<any>(`/api/v1/oracletrust/relationships/${encodeURIComponent(id)}/validate`, {
      method: 'POST',
      body: JSON.stringify({ reviewer, review_note: reviewNote }),
    }),
  analyzeOracleTrust: (_jobId: string, evidenceIds: string[]) =>
    requestJson<any>('/api/v1/oracletrust/analyze', {
      method: 'POST',
      body: JSON.stringify({ evidence_ids: evidenceIds }),
    }),
  runFaultExperiment: (payload: Record<string, unknown>) =>
    requestJson<any>('/api/v1/oracletrust/fault-experiment', { method: 'POST', body: JSON.stringify(payload) }),
  evaluateOracleTrustBaselines: () =>
    requestJson<any>('/api/v1/oracletrust/evaluate', { method: 'POST' }),

  submitJob: async (payload: Record<string, unknown>) => {
    const res = await requestJson<any>('/api/v1/jobs', { method: 'POST', body: JSON.stringify(payload) });
    const jobId = res.job_id || res.id || '';
    return { ...res, id: jobId, job_id: jobId };
  },
  getJob: async (jobId: string) => {
    const res = await requestJson<any>(`/api/v1/jobs/${encodeURIComponent(jobId)}`);
    const resolvedId = res.job_id || res.id || jobId;
    return { ...res, id: resolvedId, job_id: resolvedId };
  },
  cancelJob: async (jobId: string) => {
    const res = await requestJson<any>(`/api/v1/jobs/${encodeURIComponent(jobId)}/cancel`, { method: 'POST' });
    const resolvedId = res.job_id || res.id || jobId;
    return { ...res, id: resolvedId, job_id: resolvedId };
  },

  astLockValidate: (source: string, specificationId?: string) =>
    requestJson<any>('/api/v1/ast-lock/validate', {
      method: 'POST',
      body: JSON.stringify({ source, specification_id: specificationId || null }),
    }),
  indexRepository: (path: string) =>
    requestJson<any>('/api/v1/repositories/index', { method: 'POST', body: JSON.stringify({ path }) }),
  repoImpact: (repoId: string, symbols: string[]) =>
    requestJson<any>(`/api/v1/repositories/${encodeURIComponent(repoId)}/impact`, { method: 'POST', body: JSON.stringify({ symbols }) }),
  repoContext: (repoId: string, query: string) =>
    requestJson<any>(`/api/v1/repositories/${encodeURIComponent(repoId)}/context`, { method: 'POST', body: JSON.stringify({ query }) }),

  verifyCpp: async (source: string, timeoutSeconds = 20) => {
    const payload = await requestJson<any>('/api/v1/verification/cpp', { method: 'POST', body: JSON.stringify({ source, timeout_seconds: timeoutSeconds }) });
    const inner = payload?.result && typeof payload.result === 'object' ? payload.result : payload;
    return {
      ...inner,
      ...(payload?.scope && !inner?.scope ? { scope: payload.scope } : {}),
    };
  },
  verifyStatic: (source: string) =>
    requestJson<any>('/api/v1/verification/static', { method: 'POST', body: JSON.stringify({ source, timeout_seconds: 20 }) }),
  verifySanitizer: (source: string, sanitizer: 'address' | 'undefined' | 'thread') =>
    requestJson<any>(`/api/v1/verification/sanitizer?sanitizer=${sanitizer}`, {
      method: 'POST',
      body: JSON.stringify({ source, timeout_seconds: 30 }),
    }),

  runUnit: (specificationId: string, source: string, cases: any[]) =>
    requestJson<any>('/api/v1/testoracle/unit', {
      method: 'POST',
      body: JSON.stringify({ specification_id: specificationId, source, cases }),
    }),
  runRapidCheck: (
    specificationId: string,
    source: string,
    propertyExpression: string,
    justification: string,
    maxSuccess = 100,
    seed = 42,
    expectedSpecificationHash?: string,
  ) =>
    requestJson<any>('/api/v1/testoracle/rapidcheck', {
      method: 'POST',
      body: JSON.stringify({
        specification_id: specificationId,
        expected_specification_hash: expectedSpecificationHash || undefined,
        source,
        property_expression: propertyExpression,
        justification,
        max_success: maxSuccess,
        seed,
      }),
    }),
  runMutation: (specificationId: string, source: string, cases: any[], limit = 20) =>
    requestJson<any>('/api/v1/testoracle/mutation', {
      method: 'POST',
      body: JSON.stringify({ specification_id: specificationId, source, cases, limit }),
    }),
  runProofCraft: (payload: Record<string, unknown>) =>
    requestJson<any>('/api/v1/proofcraft/check', { method: 'POST', body: JSON.stringify(payload) }),
  runRepair: async (payload: Record<string, unknown>) => {
    const res = await requestJson<any>('/api/v1/repair/run', { method: 'POST', body: JSON.stringify(payload) });
    const rid = res.repair_run_id || res.repair_id;
    return rid ? { ...res, repair_id: rid, repair_run_id: rid } : res;
  },
  rollbackRepair: (repairId: string, revision: number) =>
    requestJson<any>(`/api/v1/repair/${encodeURIComponent(repairId)}/rollback`, {
      method: 'POST',
      body: JSON.stringify({ revision }),
    }),

  stratarouteCompare: (budgetSeconds = 120) =>
    requestJson<any>(`/api/v1/strataroute/compare?budget_seconds=${budgetSeconds}`, { method: 'POST' }),
  listReceipts: async () => {
    const payload = await requestJson<any>('/api/v1/receipts');
    const receipts = Array.isArray(payload?.receipts)
      ? payload.receipts.map((r: any) => {
          const id = String(r?.id || r?.receipt_id || '');
          return { ...r, id, receipt_id: String(r?.receipt_id || id) };
        })
      : [];
    return { ...payload, receipts };
  },
  getReceipt: async (receiptId: string) => {
    const r = await requestJson<any>(`/api/v1/receipts/${encodeURIComponent(receiptId)}`);
    const id = String(r?.id || r?.receipt_id || receiptId || '');
    return { ...r, id, receipt_id: String(r?.receipt_id || id) };
  },
  listDevTasks: () => requestJson<any>('/api/v1/benchmarks/tasks'),
  getDevTask: (taskId: string) => requestJson<any>(`/api/v1/benchmarks/tasks/${encodeURIComponent(taskId)}`),
  benchmarkReport: () => requestJson<any>('/api/v1/benchmarks/report'),
  benchmarkCatalog: () => requestJson<any>('/api/v1/benchmarks'),
};
