import type {
  JwtAuditResponse,
  LogTriageResponse,
  OpenApiParseResponse,
  ScanRequestPayload,
  ScanResponse,
} from '../types';

const DEFAULT_API_BASE = import.meta.env.DEV ? 'http://localhost:8000' : '';
const API_BASE = (import.meta.env.VITE_API_URL ?? DEFAULT_API_BASE).replace(/\/$/, '');

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { 'Content-Type': 'application/json', ...(init?.headers ?? {}) },
    ...init,
  });
  if (!res.ok) {
    const errBody = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(errBody.detail || `Request failed (${res.status})`);
  }
  return res.json() as Promise<T>;
}

export const apiClient = {
  health: () => requestJson<{ status: string; service: string }>('/api/health'),

  getDemoTokens: () =>
    requestJson<{ user_a_token: string; user_b_token: string }>('/api/demo/demo-tokens'),

  parseOpenApi: (specContent: string) =>
    requestJson<OpenApiParseResponse>('/api/openapi/parse', {
      method: 'POST',
      body: JSON.stringify({ spec_content: specContent }),
    }),

  auditJwt: (payload: {
    token: string;
    target_url?: string;
    method?: string;
    check_weak_secrets?: boolean;
  }) =>
    requestJson<JwtAuditResponse>('/api/jwt/audit', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  runScan: (payload: ScanRequestPayload) =>
    requestJson<ScanResponse>('/api/scan', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  exportMarkdown: async (scan: ScanResponse): Promise<string> => {
    const res = await fetch(`${API_BASE}/api/scan/export/markdown`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(scan),
    });
    if (!res.ok) {
      throw new Error(`Export failed (${res.status})`);
    }
    return res.text();
  },

  getSampleLog: () => requestJson<{ log_content: string }>('/api/logs/sample'),

  triageLogs: (logContent: string) =>
    requestJson<LogTriageResponse>('/api/logs/triage', {
      method: 'POST',
      body: JSON.stringify({ log_content: logContent }),
    }),
};
