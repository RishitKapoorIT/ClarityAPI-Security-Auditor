export type Severity = 'high' | 'medium' | 'low' | 'info' | 'pass';

export type AppPage = 'login' | 'scan' | 'jwt' | 'results';

export interface EndpointSpec {
  method: string;
  path: string;
  summary: string;
  requires_auth: boolean;
  parameters: string[];
}

export interface Finding {
  id: string;
  title: string;
  category: string;
  severity: Severity;
  endpoint: string;
  description: string;
  evidence: string;
  remediation: string;
  curl_poc: string;
}

export interface JwtAuditResponse {
  valid_format: boolean;
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  is_expired: boolean | null;
  expires_at: string | null;
  findings: Finding[];
  summary: string;
}

export interface OpenApiParseResponse {
  title: string;
  version: string;
  server_url: string;
  endpoints: EndpointSpec[];
}

export interface ScanSummary {
  total_endpoints: number;
  total_findings: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  passed: number;
  score: number;
}

export interface ScanResponse {
  scan_id: string;
  base_url: string;
  started_at: string;
  completed_at: string;
  discovered_endpoints: EndpointSpec[];
  findings: Finding[];
  summary: ScanSummary;
}

export interface ScanRequestPayload {
  base_url: string;
  openapi_spec?: string;
  endpoints?: EndpointSpec[];
  user_a_token?: string;
  user_b_token?: string;
  run_jwt_checks: boolean;
  run_bola_checks: boolean;
  run_hygiene_checks: boolean;
}
