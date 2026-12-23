export interface ApiHealth {
  status: string;
  version: string;
}

export interface ModelStatus {
  available: boolean;
  runtime: string;
  model_path_configured: boolean;
  model_file_present: boolean;
  model_size_bytes: number | null;
  model_identity: string | null;
  model_sha256: string | null;
  endpoint: string | null;
  pid: number | null;
  context_size: number;
  threads: number;
  gpu_layers: number;
  default_temperature?: number;
  speculative_enabled?: boolean;
  load_seconds: number | null;
  peak_rss_bytes: number | null;
  last_generation_metrics?: {
    elapsed_seconds?: number;
    time_to_first_token_seconds?: number;
    prompt_tokens?: number;
    generated_tokens?: number;
    tokens_per_second?: number;
  } | null;
}

export interface SystemInfo {
  platform?: string;
  os?: string;
  python: string;
  cpu?: { model_name?: string; logical_cores?: number; physical_cores?: number; avx2?: boolean };
  memory?: { total_bytes?: number; available_bytes?: number; used_percent?: number };
  disk?: { free_bytes?: number; total_bytes?: number };
  gpu_and_acceleration?: { llama_server_devices?: string[]; backends?: Record<string, boolean> };
  tools?: Record<string, any>;
  capabilities?: Record<string, boolean>;
  sandbox: {
    ready?: boolean;
    platform: string;
    bubblewrap: string | null;
    systemd_run: string | null;
    compiler?: string | null;
    non_root?: boolean;
    reason?: string | null;
  };
  hardware?: {
    cpu?: { model_name?: string; logical_cores?: number; physical_cores?: number; avx2?: boolean };
    memory?: { total_bytes?: number; available_bytes?: number; used_percent?: number };
    disk?: { free_bytes?: number };
    gpu_and_acceleration?: { llama_server_devices?: string[]; backends?: Record<string, boolean> };
    tools?: Record<string, any>;
    capabilities?: Record<string, boolean>;
    model?: { fits_available_cpu_ram?: boolean; estimated_cpu_runtime_ram_bytes?: number };
  };
}

export interface SpecificationData {
  specification_id: string;
  title: string;
  description: string;
  language: string;
  language_standard: string;
  function_name: string | null;
  interface: string | null;
  parameter_types: string[];
  return_type: string | null;
  input_domain: string | null;
  output_contract: string | null;
  preconditions: string[];
  postconditions: string[];
  invariants: string[];
  edge_cases: string[];
  error_conditions: string[];
  memory_constraints: string | null;
  time_constraints: string | null;
  performance_requirements?: string | null;
  complexity_constraints?: string | null;
  existing_api_constraints?: string[];
  user_assumptions: string[];
  model_assumptions: string[];
  unspecified_requirements?: string[];
  ambiguity_items: string[];
  source_references: string[];
  user_confirmed_decisions?: string[];
  origin: string;
  version: number;
  content_hash: string;
  validation_state?: string;
}

export interface CounterfactualReport {
  specification_id: string;
  specification_status: string;
  challenge_count: number;
  challenges: Array<{
    challenge_id: string;
    dimension: string;
    discriminating_input: string;
    candidate_interpretations: Array<{
      interpretation: string;
      supporting_evidence_ids: string[];
    }>;
    status: string;
  }>;
  policy: string;
}

export interface EvidenceNodeRecord {
  id: string;
  node_id?: string;
  node_type: string;
  source_category?: string;
  content: string;
  source: string;
  source_path: string | null;
  line_reference: string | null;
  content_hash: string;
  version: string;
  origin: string;
  validation_state: string;
  classification?: string;
  authority_tier?: number;
  metadata?: Record<string, any>;
}

export interface RelationshipRecord {
  id: string;
  relationship_id?: string;
  source_node: string;
  target_node: string;
  relationship_type: string;
  justification: string;
  evidence_reference?: string | null;
  validation_state: string;
}

export interface ProofReceiptData {
  receipt_id: string;
  request_id?: string;
  task_id: string;
  created_at: string;
  status: string;
  scope: string;
  reason?: string;
  specification_hash?: string | null;
  initial_code_hash?: string | null;
  final_code_hash?: string | null;
  model_identity?: string | null;
  model_version?: string | null;
  model_sha256?: string | null;
  compiler_version?: string | null;
  compiler_flags?: string[];
  compilation_status?: string | null;
  warnings_and_errors?: string;
  execution_time?: number;
  stage_timings_seconds?: {
    generation?: number | null;
    sandbox_compile_run?: number | null;
    static_analysis?: number | null;
    ast_lock?: number | null;
    sanitizers?: number | null;
    tests?: number | null;
    fuzzing?: number | null;
    mutation?: number | null;
    proofcraft?: number | null;
    repair?: number | null;
    total_verification?: number | null;
    end_to_end?: number | null;
  } | null;
  receipt_sha256?: string | null;
  integrity_note?: string | null;
  tokens_per_second?: number | null;
  inference_latency_seconds?: number | null;
  peak_memory_bytes?: number | null;
  executed_checks?: string[];
  skipped_checks?: string[];
  skipped_verification?: string[];
  timeouts?: string[];
  test_provenance?: string | Record<string, string> | null;
  known_limitations?: string[];
  token_count?: { prompt_tokens?: number | null; generated_tokens?: number | null };
  inference_latency?: {
    time_to_first_token_seconds?: number | null;
    total_elapsed_seconds?: number | null;
    tokens_per_second?: number | null;
  };
  mutation_statistics?: {
    total_generated?: number;
    killed?: number;
    survived?: number;
    invalid?: number;
    suspected_equivalent?: number;
    mutation_score?: number | null;
  } | null;
  formal_properties_checked?: Array<Record<string, unknown>>;
  verification_plan?: {
    algorithm?: string;
    plan_status?: string;
    risk_indicators?: string[];
    risks_detected?: string[];
    covered_risks?: string[];
    uncovered_risks?: string[];
    actions?: Array<{ name: string; status?: string; estimated_seconds: number; selection_reason?: string; reason?: string; new_risk_coverage?: string[] }>;
    unavailable_actions?: Array<{ name: string; reason: string; status?: string }>;
    skipped?: Array<{ name: string; reason: string }>;
    escalated_actions?: string[];
  } | null;
  compile_and_run?: {
    status?: string;
    reason?: string;
    stdout?: string;
    stderr?: string;
    elapsed_seconds?: number;
  } | null;
  ast_lock_result?: {
    status?: string;
    semantic_ast?: boolean;
    engine?: string;
    signature_mismatches?: string[];
    unknown_symbol_references?: Array<Record<string, unknown>>;
    functions?: Array<{ name: string; qualified_type?: string; definition?: boolean }>;
    methods?: Array<{ name: string; qualified_type?: string }>;
    records?: Array<{ name: string; tag?: string; fields?: Array<{ name: string; type: string }> }>;
    namespaces?: Array<{ name: string }>;
    calls?: Array<{ name: string; known_local_symbol?: boolean }>;
    diagnostics?: string;
  } | null;
  sanitizer_results?: Record<string, { status?: string; stderr?: string; stdout?: string; elapsed_seconds?: number }> | null;
  repair_history?: RepairResultData | null;
}

export interface RepairAttemptRecord {
  attempt: number;
  status: string;
  revision?: number;
  reason?: string;
  patch?: string;
  patch_summary?: string;
  regressed_cases?: string[];
  test_result?: { status?: string; passed_cases?: number; failed_cases?: number };
}

export interface RepairRevisionRecord {
  revision: number;
  source_code: string;
  sha256: string;
  verification?: Record<string, unknown> | null;
}

export interface RepairResultData {
  repair_id?: string;
  repair_run_id?: string;
  status: string;
  attempts: RepairAttemptRecord[];
  revisions: RepairRevisionRecord[];
  final_revision: number;
  final_source_code?: string;
  initial_code_hash?: string;
  final_code_hash?: string;
  elapsed_seconds?: number;
  scope?: string;
}

export interface JobRecord {
  id: string;
  job_id?: string;
  state: string;
  progress?: { phase?: string; message?: string; percent?: number } | null;
  error?: string | null;
  result?: {
    specification?: SpecificationData;
    requirement_provenance?: {
      explicit_user_requirements?: string[];
      evidence_supported_requirements?: string[];
      model_inferred_assumptions?: string[];
    };
    initial_source_code?: string;
    source_code?: string;
    ast_lock?: ProofReceiptData["ast_lock_result"];
    oracletrust?: {
      status?: string;
      classifications?: Array<{ node_id: string; classification: string; authority_tier?: number }>;
      contradictions?: Array<Record<string, unknown>>;
      unresolved_count?: number;
    };
    oracletrust_analysis?: {
      status?: string;
      classifications?: Array<{ node_id: string; classification: string; authority_tier?: number }>;
      contradictions?: Array<Record<string, unknown>>;
      unresolved_count?: number;
    };
    verification_plan?: ProofReceiptData["verification_plan"];
    verification?: ProofReceiptData["compile_and_run"];
    test_results?: Record<string, any> | null;
    sanitizers?: ProofReceiptData["sanitizer_results"];
    sanitizer_results?: ProofReceiptData["sanitizer_results"];
    repair?: RepairResultData | null;
    receipt?: ProofReceiptData;
  } | null;
  receipt?: ProofReceiptData | null;
}
