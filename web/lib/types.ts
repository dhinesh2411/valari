export type UUID = string;

export interface Engagement {
  id: UUID; name: string; scope_rules: Record<string, unknown>;
  coverage_profile?: "quick" | "standard" | "deep";
  allow_destructive?: boolean;
  authorized_by?: string; authorization_reference?: string;
  authorization_confirmed?: boolean; authorization_confirmed_at?: string | null;
  authorization_scope_hash?: string;
  allow_scanners?: boolean; accept_invalid_tls?: boolean;
  max_requests_per_second?: number; rules_notes?: string;
  budget_minutes?: number; budget_usd?: number; recon_enabled?: boolean;
  created_at: string; updated_at: string;
}
export interface Asset {
  id: UUID; engagement_id: UUID; type: string; value: string;
  parent_id: UUID | null; discovered_by: string; created_at: string;
  tested?: boolean; findings_count?: number; last_activity_at?: string | null;
}
export interface Task {
  id: UUID; engagement_id: UUID; goal: string; status: string;
  llm_profile_id: UUID | null; budget_tokens: number; budget_turns: number;
  tokens_used: number; turns_used: number;
  budget_usd?: number; budget_seconds?: number; cost_usd?: number;
  resume_count?: number; auto_resume?: boolean; auto_resume_count?: number;
  max_workers: number;
  worker_rotation_enabled: boolean; campaign_id: string | null; red_team_activity_id?: UUID | null; incident_notes: string;
  approval_mode: string; tool_ids: string[];
  error: string; started_at: string | null;
  finished_at: string | null; created_at: string; updated_at: string;
}
export interface TaskDetail extends Task {
  role_profiles?: Record<string, UUID>;
  findings_count?: number; pending_approvals?: number; session_count?: number;
  coverage_total: number; coverage_tested: number; coverage_percent: number;
  matrix_total?: number; matrix_tested?: number; matrix_percent?: number;
}
export interface SessionDebug {
  session_id: UUID; system_prompt: string; user_prompt: string;
  tools: Array<{ name: string; source: string; risk?: string }>;
  skills: Array<{ id: UUID; name: string; source: string }>;
  model: string; created_at: string;
}
export interface Branding {
  org_name: string;
  has_logo: boolean;
  logo_url?: string;
  logo_mime?: string;
  logo_filename?: string;
  logo_size?: number;
  logo_width?: number;
  logo_height?: number;
  updated_at?: string;
  updated_by?: string;
}
export interface Skill {
  id: UUID; name: string; description: string; source: string;
  content?: string; files?: Array<{ name: string; content: string }>;
  tags?: string[]; category?: string; license?: string; version?: string;
  enabled?: boolean; content_chars?: number; content_sha256?: string;
  source_path?: string; pack?: string;
  created_at: string; updated_at: string;
}
export interface SkillPolicy {
  id?: UUID; engagement_id: UUID; mode: "manual" | "auto" | "off";
  max_worker: number; max_planner: number; max_reporter: number;
  max_chars: number; include: string[]; exclude: string[];
}
export interface AgentDefinition {
  id: UUID; name: string; base_role: string; system_prompt: string;
  tool_ids: string[]; skill_ids: string[];
  llm_profile_id: UUID | null; created_by: string;
  created_at: string; updated_at: string;
}
export interface Session {
  id: UUID; task_id: UUID; agent_role: string; model_profile: string;
  parent_session_id: UUID | null; intent_node_id: UUID | null;
  opencode_session_id: string | null; status: string; error: string;
  started_at: string; ended_at: string | null;
}
export interface ToolCall {
  id: UUID; session_id: UUID; tool_name: string; input: unknown;
  output?: unknown; raw_event?: unknown; approved: boolean; status: string;
  target: string; scope_verdict?: unknown; evidence_id: UUID | null;
  error: string; started_at: string | null; finished_at: string | null;
  created_at: string;
}
export interface Approval {
  id: UUID; tool_call_id: UUID; rule_matched: string | null;
  decided_by: string | null; decided_by_user: string | null;
  decision: string; reason: string; expires_at: string | null;
  decided_at: string | null; created_at: string;
}
export interface ApprovalQueueItem extends Approval {
  tool_name: string; tool_input: unknown; target: string;
  tool_call_status: string; task_id: UUID; task_goal: string;
  engagement_id: UUID; engagement_name: string; session_id: UUID;
  agent_role: string;
}
export interface ApprovalRule {
  id: UUID; name: string; priority: number; match_type: string;
  pattern: string; pattern_jsonb: unknown; tool_pattern: string;
  effect: string; auto_decision: string | null; engagement_id: UUID | null;
  created_by: string; enabled: boolean; created_at: string;
}
export interface Finding {
  id: UUID; task_id: UUID; node_id: UUID | null; title: string;
  severity: string; poc: unknown; evidence_id: UUID | null; status: string;
  technique_ids: string[]; incident_notes: string; detected: string; assigned_to: string;
  endpoint?: string; method?: string; path?: string; param?: string; vulnerability_class?: string;
  cvss_vector?: string; cvss_score?: number | null; vrt?: string; cwe?: string; remediation?: string;
  verification_status?: string; verification_reason?: string;
  triage_state?: string; triage_note?: string; triage_updated_by?: string; triage_updated_at?: string | null;
  known_issue_id?: UUID | null; known_issue_match_reason?: string;
  created_at: string; updated_at: string;
}
export interface FindingDetail extends Finding { evidence?: Evidence }
export interface EvidenceAnnotation {
  x: number; y: number; w: number; h: number; label: string; color: string;
}
export interface Evidence {
  id: UUID; task_id: UUID | null; request: unknown; response: unknown;
  method: string; url: string; status_code: number | null; sha256: string;
  size_bytes: number; source: string; annotations?: EvidenceAnnotation[]; captured_at: string;
}
export interface HumanPOC {
  finding_id: UUID; url: string; method: string; cvss: string; cvss_vector: string;
  description: string; impact: string; steps: string[]; curl: string;
  remediation: string; verification: string; verified: boolean;
}
export interface EngagementMemory {
  id: UUID; engagement_id: UUID; task_id: UUID | null; finding_id: UUID | null;
  kind: string; title: string; content: string; tags: string[];
  created_by: string; created_at: string;
}
export interface OOBToken {
  id: UUID; task_id: UUID; token: string; url: string; label: string;
  hits: number; expires_at: string | null; created_at: string;
}
export interface OOBHit {
  id: UUID; token_id: UUID; token: string; method: string; path: string;
  query: string; headers: Record<string, string[]>; body: string;
  remote_addr: string; created_at: string;
}
export interface ProcessingNode {
  id: UUID; task_id: UUID; type: string; content: unknown;
  technique_ids: string[]; incident_notes: string; detected: string; created_at: string;
}
export interface ExplorationEdge {
  from_node_id: UUID; to_node_id: UUID; kind: string; created_at: string;
}
export interface Anchor { node_id: UUID; asset_id: UUID; created_at: string }
export interface Graph { nodes: ProcessingNode[]; edges: ExplorationEdge[]; anchors: Anchor[] }
export interface LLMProfile {
  id: UUID; name: string; provider?: string; format: string; base_url: string; model: string;
  api_key_last4: string; has_api_key: boolean; extra_headers: Record<string, string>;
  reasoning_effort?: string; input_price_per_m?: number; output_price_per_m?: number;
  enabled: boolean; created_at: string; updated_at: string;
}
export interface TaskLLMProfile {
  profile_id: UUID; name: string; format: string; base_url: string;
  model: string; enabled: boolean;
}
export interface TaskLLMConfig {
  task_id: UUID; planner: TaskLLMProfile | null; worker: TaskLLMProfile | null;
  reporter: TaskLLMProfile | null; worker_profiles: TaskLLMProfile[];
  worker_rotation_enabled: boolean;
}
export interface FindingRetest {
  id: UUID; finding_id: UUID; session_id: UUID | null;
  verdict: string | null; evidence_id: UUID | null; notes: string;
  status: string; created_at: string; finished_at: string | null;
}
export interface Replay {
  id: UUID; task_id: UUID; evidence_id: UUID; finding_id: UUID | null;
  session_id: UUID | null; tool_call_id: UUID | null; status: string;
  result_evidence_id: UUID | null;
  target_principal_id?: UUID | null;
  diff?: { original_status?: number; replay_status?: number; status_match?: boolean; original_bytes?: number; replay_bytes?: number; length_delta?: number; body_hash_match?: boolean; body_similarity?: number } | null;
  error: string;
  created_at: string; finished_at: string | null;
}
export interface CoverageAnchor {
  asset_id: UUID; node_id: UUID; node_type: string; content: unknown;
  task_id: UUID; task_goal: string;
}
export interface CoverageGraph {
  assets: Asset[]; anchors: CoverageAnchor[]; findings: Finding[];
}
export interface LLMUsage {
  id: UUID; task_id: UUID; session_id: UUID; tokens: number; turns: number;
  input_tokens?: number; output_tokens?: number; cost_usd?: number;
  created_at: string;
}
export interface UsageResponse {
  task_id: UUID; items: LLMUsage[];
  totals: { tokens: number; turns: number; cost_usd?: number };
  budget: {
    tokens: number; turns: number; remaining_tokens: number | null;
    remaining_turns: number | null; unlimited: boolean;
    usd?: number; seconds?: number;
  };
}
export interface LogEntry {
  seq?: number; time: string; level: string; message: string;
  attrs?: Record<string, unknown>;
}
export interface TaskMessage {
  id: UUID; task_id: UUID; role: string; content: string; created_at: string;
}
export interface RedTeamPhase {
  phase: string; goal: string; technique_ids: string[]; tool_slugs?: string[]; status: string;
}
export interface RedTeamActivity {
  id: UUID; engagement_id: UUID; name: string; objective: string;
  adversary_profile: string; rules_of_engagement: string; authorization_ref: string;
  phases: RedTeamPhase[]; status: string; created_by: string; created_at: string; updated_at: string;
}
export interface RedTeamActivityDetail extends RedTeamActivity { tasks: Task[] }

export interface ArsenalItem {
  slug: string; name: string; category: string; category_label: string;
  section: number; subcategory: string; phase: string;
  kind: "tool" | "framework" | "resource" | string;
  adapter: "native" | "external" | "reference" | string;
  tool_slug: string; registry_tier: number; risk_tier: string; description: string; url: string;
  tags: string[]; techniques: string[]; source: string;
}
export interface ArsenalFacet { value: string; label?: string; count: number }
export interface ArsenalFacets {
  total: number; categories: ArsenalFacet[]; phases: ArsenalFacet[];
  kinds: ArsenalFacet[]; adapters: ArsenalFacet[]; native: number;
}
export interface ArsenalResponse extends ListResponse<ArsenalItem> {
  facets: ArsenalFacets; source: string;
}
export interface RedTeamTemplate {
  id: string; name: string; description: string;
  phases: Array<{ phase: string; goal: string; technique_ids: string[]; categories: string[]; tool_slugs: string[] }>;
}

export interface H1Report {
  id: number; program: string; title: string; severity: string;
  weakness: string; snippet: string; url: string;
}
export interface H1SearchResponse { enabled: boolean; query: string; items: H1Report[] }

export interface ListResponse<T> {
  items: T[]; total: number; limit?: number; offset?: number;
}
export interface ScopeRules {
  allowed_domains?: string[]; allowed_cidrs?: string[]; allowed_ports?: number[];
  denied_domains?: string[]; denied_cidrs?: string[]; denied_ports?: number[];
  allowed_schemes?: string[];
  allowed_path_prefixes?: string[]; denied_path_prefixes?: string[];
}

export interface ToolDefinition {
  id: UUID; name: string; slug: string; opencode_name: string;
  category: string; tier: number; binary_or_mcp: string; invocation: unknown;
  requires_network: boolean; default_enabled: boolean;
  risk_tier: string; note: string; created_at: string; updated_at: string;
}
export interface EngagementTool extends ToolDefinition { enabled: boolean; }
export interface MCPServerConfig {
  id: UUID; name: string; transport: string; connection: unknown; enabled: boolean;
  allowed_agent_roles: string[]; risk_tier: string; note: string;
  created_at: string; updated_at: string;
}
export interface ScopePreviewAsset {
  id: UUID; type: string; value: string; in_scope: boolean; reason: string;
}
export interface ScopePreview {
  engagement_id: UUID; included: number; excluded: number; empty: boolean;
  assets_total: number; assets_in: number; assets_out: number;
  assets: ScopePreviewAsset[];
}

export interface ProfileHealth {
  id: UUID; name: string; format: string; model: string; enabled: boolean;
  last_success_at: string | null; last_error_at: string | null;
  last_error: string; recent_calls: number; recent_fails: number; error_rate: number;
}
export interface TaskHealth {
  id: UUID; goal: string; status: string; error: string;
  tokens_used: number; budget_tokens: number; turns_used: number; budget_turns: number;
  burn_tokens_per_min: number; burn_turns_per_hour: number;
  active_sessions: number; pending_approvals: number; updated_at: string;
}
export interface OperatorHealth {
  generated_at: string; db_ok: boolean; profiles: ProfileHealth[];
  tasks: TaskHealth[]; active_sessions: number; pending_approvals: number;
  running_tasks: number; stalled_tasks: number;
}

export interface Campaign {
  id: UUID; name: string; objective: string; status: string;
  created_by: string; created_at: string; updated_at: string;
}
export interface CampaignDetail extends Campaign {
  tasks: Task[]; findings: FindingDetail[]; nodes: ProcessingNode[];
}
export interface User {
  id: UUID; username: string; role: string; enabled: boolean;
  created_at: string; updated_at: string;
}
export interface AuditLog {
  id: UUID; actor: string; role: string; method: string; path: string; status: number;
  resource_type: string; resource_id: string; remote: string;
  detail: unknown; created_at: string;
}
export interface AttackTechnique {
  id: string; name: string; tactics: string[]; stage: string;
}
export interface AttackCatalog {
  items: AttackTechnique[]; stages: string[]; total: number;
}

export interface Principal {
  id: UUID; engagement_id: UUID; name: string; role_label: string;
  auth_method: string; login_macro: Array<Record<string, unknown>>; created_at: string;
  login_macro_steps?: number;
  login_url: string; login_strategy: string;
  success_selector: string; success_url_contains: string; failure_selector: string;
  auto_login: boolean;
  username_field: string; password_field: string; token_json_path: string;
  session_ttl_seconds: number; token_storage_key: string;
  header_names: string[] | null;
  has_username: boolean; has_password: boolean; has_totp: boolean;
}
export interface PrincipalSession {
  id: UUID; principal_id: UUID; captured_at: string; expires_at: string | null;
  status: string; last_used_at: string | null; login_count: number;
}
export interface PrincipalLoginEvent {
  task_id: UUID | null; strategy: string; result: string; reason: string; created_at: string;
}

export interface Endpoint { id: UUID; engagement_id: UUID; host: string; asset_id: UUID | null; method: string; path: string; params: unknown; auth_required: boolean; detected_tech: string; source: string; first_seen: string; last_seen: string }
export interface EndpointTest { id: UUID; endpoint_id: UUID; vulnerability_class: string; principal_id: UUID | null; result: string; evidence_id: UUID | null; tested_at: string }


export interface SourceScan {
  id: UUID; engagement_id: UUID; task_id: UUID; llm_profile_id: UUID | null;
  name: string; root_path: string; snapshot_dir?: string;
  status: string; phase: string; error: string;
  inventory: Record<string, unknown>; plan: Record<string, unknown>; summary: Record<string, unknown>;
  options?: Record<string, unknown>; created_by: string;
  started_at: string | null; finished_at: string | null; created_at: string; updated_at: string;
}
export interface SourceCandidate {
  id: UUID; source_scan_id: UUID; task_id: UUID; fingerprint: string;
  title: string; severity: string; cwe: string; vulnerability_class: string;
  file: string; line: number; end_line: number;
  summary: string; evidence: string; data_flow: string; impact: string; remediation: string;
  state: string; validation_reason: string;
  advocate_verdict?: unknown; skeptic_verdict?: unknown; judge_verdict?: unknown;
  poc: Record<string, unknown>; finding_id: UUID | null;
  created_at: string; updated_at: string;
}
export interface ValidationCouncil {
  id: UUID; finding_id: UUID; status: string;
  advocate?: unknown; skeptic?: unknown; judge?: unknown;
  verdict: string; severity: string; cwe: string; reason: string; error: string;
  created_by: string; started_at: string | null; finished_at: string | null; created_at: string;
}
export interface FindingReview {
  id: UUID; engagement_id: UUID; task_id: UUID; status: string;
  summary: Record<string, unknown>; error: string; created_by: string;
  started_at: string | null; finished_at: string | null; created_at: string;
}
export interface FindingPOCRun {
  id: UUID; finding_id: UUID; status: string;
  language: string; script: string; prerequisites: string; expected: string;
  output: string; control_output: string; reason: string; runner: string; created_by: string;
  started_at: string | null; finished_at: string | null; created_at: string;
}


// ── Phase B types ────────────────────────────────────────────────────────────

export interface ReconRun {
  id: UUID; engagement_id: UUID; task_id?: UUID | null; base_url: string; status: string;
  requests: number; routes_found: number; new_routes: number; error: string;
  summary: Record<string, unknown>; created_by: string;
  started_at: string | null; finished_at: string | null; created_at: string;
}
export interface ReconRoute {
  id: UUID; engagement_id: UUID; recon_run_id?: UUID | null;
  method: string; path: string; url: string; status_code?: number | null;
  kind: string; source: string; allow?: string; created_at: string;
}
export interface CoverageLedgerEntry {
  id: UUID; engagement_id: UUID; task_id: UUID; tool_call_id?: UUID | null;
  method: string; path: string; host: string;
  vulnerability_classes: string[]; identities: string[]; excerpt: string; observed_at: string;
}
export interface CoverageLedgerGap {
  method: string; path: string; classes: string[]; identities: string[]; state_change: boolean;
}
export interface CoverageLedgerSummary {
  engagement_id: UUID; entries: number; routes: number;
  classes_never_tried: string[]; routes_with_no_class: number;
  routes_with_one_identity_or_none: number; least_tested: CoverageLedgerGap[];
  text: string; items?: CoverageLedgerEntry[];
}
export interface TaskNote {
  id: UUID; task_id: UUID; engagement_id: UUID; session_id?: UUID | null;
  kind: string; text: string; created_by: string; created_at: string;
}
export interface AttackChainItem {
  title: string; finding_ids: string[]; steps: string[];
  combined_impact: string; confidence: string;
}
export interface AttackChainRun {
  id: UUID; engagement_id: UUID; task_id: UUID; status: string;
  chains: AttackChainItem[]; summary: Record<string, unknown>;
  error: string; created_by: string;
  started_at: string | null; finished_at: string | null; created_at: string;
}
export interface KnownIssue {
  id: UUID; engagement_id: UUID; finding_id?: UUID | null;
  title: string; vulnerability_class: string; cwe: string; endpoint: string;
  target_url: string; language: string; poc_script: string; expected: string;
  last_result: string; last_reason: string; last_run_at: string | null;
  created_by: string; created_at: string; updated_at: string;
}
export interface KnownIssueRun {
  id: UUID; known_issue_id: UUID; engagement_id: UUID; task_id?: UUID | null;
  status: string; reason: string; output: string; control_output: string;
  runner: string; created_by: string;
  started_at: string | null; finished_at: string | null; created_at: string;
}
export interface KnownIssueMatchItem {
  finding_id: string; issue_id: string | null; reason: string;
}
export interface KnownIssueMatch {
  id: UUID; engagement_id: UUID; task_id?: UUID | null; status: string;
  matches: KnownIssueMatchItem[]; error: string; created_by: string;
  started_at: string | null; finished_at: string | null; created_at: string;
}
export interface FindingTriageEntry {
  id: UUID; finding_id: UUID; state: string; note: string; actor: string; created_at: string;
}
export interface ModelPricing {
  id: UUID; pattern: string; input_usd_per_m: number; cached_input_usd_per_m: number;
  output_usd_per_m: number; note: string; created_at: string; updated_at: string;
}
export interface ProviderPreset {
  key: string; label: string; format: string; base_url: string;
  default_model?: string; models?: string[]; docs_url?: string; hint?: string;
}
