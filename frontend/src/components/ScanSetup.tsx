import React, { useState } from 'react';
import { Play, FileCode2, Users, CheckSquare, Sparkles, AlertCircle, Upload, Plus, Trash2 } from 'lucide-react';
import { apiClient } from '../api/client';
import type { EndpointSpec, ScanResponse } from '../types';

interface ScanSetupProps {
  onScanComplete: (result: ScanResponse) => void;
}

const DEMO_OPENAPI = JSON.stringify(
  {
    openapi: '3.0.0',
    info: { title: 'ClarityAPI Built-in Demo', version: '1.0.0' },
    servers: [{ url: '/api/demo' }],
    paths: {
      '/users/{id}': {
        get: { summary: 'Get user profile (Intentional BOLA + weak JWT)', security: [{ bearerAuth: [] }] },
      },
      '/orders/{id}': {
        get: { summary: 'Get order (Enforces ownership & JWT)', security: [{ bearerAuth: [] }] },
      },
      '/health': {
        get: { summary: 'Public health check' },
      },
    },
  },
  null,
  2
);

export const ScanSetup: React.FC<ScanSetupProps> = ({ onScanComplete }) => {
  const [baseUrl, setBaseUrl] = useState('/api/demo');
  const [openapiSpec, setOpenapiSpec] = useState('');
  const [parsedEndpoints, setParsedEndpoints] = useState<EndpointSpec[]>([]);
  const [userAToken, setUserAToken] = useState('');
  const [userBToken, setUserBToken] = useState('');
  const [customHeaders, setCustomHeaders] = useState<{ key: string; value: string }[]>([]);
  const [runJwt, setRunJwt] = useState(true);
  const [runBola, setRunBola] = useState(true);
  const [runHygiene, setRunHygiene] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [statusMsg, setStatusMsg] = useState('');

  const handleLoadDemo = async () => {
    setError('');
    setBaseUrl('/api/demo');
    setOpenapiSpec(DEMO_OPENAPI);
    try {
      const parsed = await apiClient.parseOpenApi(DEMO_OPENAPI);
      setParsedEndpoints(parsed.endpoints);
      const toks = await apiClient.getDemoTokens();
      setUserAToken(toks.user_a_token || '');
      setUserBToken(toks.user_b_token || '');
      setStatusMsg('Loaded built-in /api/demo spec + live User A & User B tokens!');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not reach backend demo endpoint.');
    }
  };

  const handleSpecUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = async () => {
      const content = String(reader.result || '');
      setOpenapiSpec(content);
      try {
        const parsed = await apiClient.parseOpenApi(content);
        if (parsed.server_url) setBaseUrl(parsed.server_url);
        setParsedEndpoints(parsed.endpoints);
        setStatusMsg(`Uploaded & discovered ${parsed.endpoints.length} endpoint(s) from ${file.name}.`);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Failed to parse uploaded spec.');
      }
    };
    reader.readAsText(file);
  };

  const handleParseSpec = async () => {
    setError('');
    setStatusMsg('');
    if (!openapiSpec.trim()) return;
    try {
      const parsed = await apiClient.parseOpenApi(openapiSpec);
      if (parsed.server_url) setBaseUrl(parsed.server_url);
      setParsedEndpoints(parsed.endpoints);
      setStatusMsg(`Discovered ${parsed.endpoints.length} endpoint(s) from "${parsed.title}".`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to parse OpenAPI spec.');
    }
  };

  const handleRunScan = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    if (!baseUrl.trim()) {
      setError('Please provide a target Base URL.');
      return;
    }
    const headerMap: Record<string, string> = {};
    for (const h of customHeaders) {
      if (h.key.trim()) headerMap[h.key.trim()] = h.value;
    }

    setLoading(true);
    try {
      const result = await apiClient.runScan({
        base_url: baseUrl.trim(),
        openapi_spec: openapiSpec.trim() || undefined,
        endpoints: parsedEndpoints,
        user_a_token: userAToken.trim() || undefined,
        user_b_token: userBToken.trim() || undefined,
        custom_headers: headerMap,
        run_jwt_checks: runJwt,
        run_bola_checks: runBola,
        run_hygiene_checks: runHygiene,
      });
      onScanComplete(result);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Scan failed. Is the Python backend running?');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900">API Security Audit</h1>
          <p className="text-sm text-slate-600 mt-1">
            Configure an authorized target URL, upload an OpenAPI spec, and run MITRE-mapped checks.
          </p>
        </div>
        <button
          type="button"
          onClick={handleLoadDemo}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-emerald-50 hover:bg-emerald-100 text-emerald-800 border border-emerald-200 text-sm font-semibold transition"
        >
          <Sparkles className="w-4 h-4 text-emerald-600" />
          Load Demo Target
        </button>
      </div>

      {statusMsg && (
        <div className="rounded-xl bg-emerald-50 border border-emerald-200 px-4 py-3 text-sm text-emerald-800">
          {statusMsg}
        </div>
      )}

      {error && (
        <div className="rounded-xl bg-rose-50 border border-rose-200 px-4 py-3 text-sm text-rose-800 flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          {error}
        </div>
      )}

      <form onSubmit={handleRunScan} className="grid lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 space-y-6">
          {/* Target & OpenAPI Card */}
          <div className="bg-white rounded-2xl border border-slate-200 p-6 shadow-xs space-y-4">
            <div className="flex items-center gap-2 text-slate-900 font-semibold">
              <FileCode2 className="w-5 h-5 text-emerald-600" />
              Target &amp; OpenAPI Specification
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-700 mb-1.5">
                Target Base URL (e.g. /api/demo or https://staging-api.example.com)
              </label>
              <input
                type="text"
                value={baseUrl}
                onChange={(e) => setBaseUrl(e.target.value)}
                placeholder="https://staging-api.example.com"
                className="w-full px-3.5 py-2.5 rounded-xl border border-slate-300 bg-white text-slate-900 text-sm focus:outline-none focus:ring-2 focus:ring-emerald-500/40 focus:border-emerald-500"
              />
            </div>

            <div>
              <div className="flex flex-wrap items-center justify-between gap-2 mb-1.5">
                <label className="text-xs font-semibold text-slate-700">
                  OpenAPI / Swagger JSON or YAML (Optional)
                </label>
                <div className="flex items-center gap-3">
                  <label className="inline-flex items-center gap-1 text-xs font-semibold text-emerald-700 hover:text-emerald-600 cursor-pointer">
                    <Upload className="w-3.5 h-3.5" />
                    Upload File
                    <input
                      type="file"
                      accept=".json,.yaml,.yml"
                      onChange={handleSpecUpload}
                      className="hidden"
                    />
                  </label>
                  <button
                    type="button"
                    onClick={handleParseSpec}
                    className="text-xs font-semibold text-emerald-700 hover:text-emerald-600"
                  >
                    Parse Endpoints
                  </button>
                </div>
              </div>
              <textarea
                rows={7}
                value={openapiSpec}
                onChange={(e) => setOpenapiSpec(e.target.value)}
                placeholder="Paste OpenAPI 3.0 JSON or YAML here, or upload a file..."
                className="w-full px-3.5 py-2.5 rounded-xl border border-slate-300 bg-slate-50/70 text-slate-900 font-mono text-xs focus:outline-none focus:ring-2 focus:ring-emerald-500/40 focus:border-emerald-500"
              />
            </div>

            {parsedEndpoints.length > 0 && (
              <div className="pt-2">
                <p className="text-xs font-semibold text-slate-700 mb-2">
                  Discovered Endpoints ({parsedEndpoints.length})
                </p>
                <div className="flex flex-wrap gap-2">
                  {parsedEndpoints.map((ep, idx) => (
                    <span
                      key={`${ep.method}-${ep.path}-${idx}`}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-100 border border-slate-200 text-xs font-mono text-slate-800"
                    >
                      <strong className="text-emerald-700">{ep.method}</strong>
                      {ep.path}
                    </span>
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* Auth Tokens & Custom Headers Card */}
          <div className="bg-white rounded-2xl border border-slate-200 p-6 shadow-xs space-y-4">
            <div className="flex items-center gap-2 text-slate-900 font-semibold">
              <Users className="w-5 h-5 text-emerald-600" />
              Test Tokens &amp; Custom Headers
            </div>

            <div className="grid sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1.5">
                  User A Bearer Token
                </label>
                <textarea
                  rows={3}
                  value={userAToken}
                  onChange={(e) => setUserAToken(e.target.value)}
                  placeholder="eyJhbGciOiJIUzI1NiIs..."
                  className="w-full px-3 py-2 rounded-xl border border-slate-300 bg-slate-50/70 font-mono text-xs text-slate-900 focus:outline-none focus:ring-2 focus:ring-emerald-500/40"
                />
              </div>
              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1.5">
                  User B Bearer Token
                </label>
                <textarea
                  rows={3}
                  value={userBToken}
                  onChange={(e) => setUserBToken(e.target.value)}
                  placeholder="eyJhbGciOiJIUzI1NiIs..."
                  className="w-full px-3 py-2 rounded-xl border border-slate-300 bg-slate-50/70 font-mono text-xs text-slate-900 focus:outline-none focus:ring-2 focus:ring-emerald-500/40"
                />
              </div>
            </div>

            <div className="pt-2 border-t border-slate-100 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-700">
                  Custom Headers (Optional, e.g. X-API-Key)
                </span>
                <button
                  type="button"
                  onClick={() => setCustomHeaders((h) => [...h, { key: '', value: '' }])}
                  className="inline-flex items-center gap-1 text-xs font-semibold text-emerald-700 hover:text-emerald-600"
                >
                  <Plus className="w-3.5 h-3.5" />
                  Add Header
                </button>
              </div>
              {customHeaders.map((h, i) => (
                <div key={i} className="flex items-center gap-2">
                  <input
                    type="text"
                    value={h.key}
                    onChange={(e) =>
                      setCustomHeaders((prev) =>
                        prev.map((item, idx) => (idx === i ? { ...item, key: e.target.value } : item))
                      )
                    }
                    placeholder="Header Name"
                    className="flex-1 px-3 py-1.5 rounded-lg border border-slate-300 text-xs font-mono"
                  />
                  <input
                    type="text"
                    value={h.value}
                    onChange={(e) =>
                      setCustomHeaders((prev) =>
                        prev.map((item, idx) =>
                          idx === i ? { ...item, value: e.target.value } : item
                        )
                      )
                    }
                    placeholder="Value"
                    className="flex-1 px-3 py-1.5 rounded-lg border border-slate-300 text-xs font-mono"
                  />
                  <button
                    type="button"
                    onClick={() => setCustomHeaders((prev) => prev.filter((_, idx) => idx !== i))}
                    className="p-1.5 text-slate-400 hover:text-rose-600"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Right Sidebar: Modules & Launch */}
        <div className="space-y-6">
          <div className="bg-white rounded-2xl border border-slate-200 p-6 shadow-xs space-y-4">
            <div className="flex items-center gap-2 text-slate-900 font-semibold">
              <CheckSquare className="w-5 h-5 text-emerald-600" />
              Audit Modules
            </div>

            <label className="flex items-start gap-3 p-3 rounded-xl border border-slate-200 hover:bg-slate-50 cursor-pointer">
              <input
                type="checkbox"
                checked={runJwt}
                onChange={(e) => setRunJwt(e.target.checked)}
                className="mt-0.5 rounded text-emerald-600 focus:ring-emerald-500"
              />
              <div>
                <div className="text-sm font-medium text-slate-900">JWT Security Audit</div>
                <div className="text-xs text-slate-500">
                  Checks alg:none, weak dev secrets, missing expiry, and active signature enforcement.
                </div>
              </div>
            </label>

            <label className="flex items-start gap-3 p-3 rounded-xl border border-slate-200 hover:bg-slate-50 cursor-pointer">
              <input
                type="checkbox"
                checked={runBola}
                onChange={(e) => setRunBola(e.target.checked)}
                className="mt-0.5 rounded text-emerald-600 focus:ring-emerald-500"
              />
              <div>
                <div className="text-sm font-medium text-slate-900">
                  BOLA / IDOR, Method Tampering &amp; Data Leaks
                </div>
                <div className="text-xs text-slate-500">
                  Compares Unauth, User A, and User B responses and inspects exposed sensitive keys.
                </div>
              </div>
            </label>

            <label className="flex items-start gap-3 p-3 rounded-xl border border-slate-200 hover:bg-slate-50 cursor-pointer">
              <input
                type="checkbox"
                checked={runHygiene}
                onChange={(e) => setRunHygiene(e.target.checked)}
                className="mt-0.5 rounded text-emerald-600 focus:ring-emerald-500"
              />
              <div>
                <div className="text-sm font-medium text-slate-900">API Hygiene &amp; CORS</div>
                <div className="text-xs text-slate-500">
                  Audits security headers, CORS policy, rate-limit headers, and error stack leaks.
                </div>
              </div>
            </label>

            <button
              type="submit"
              disabled={loading}
              className="w-full py-3 px-4 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-60 text-white font-semibold text-sm flex items-center justify-center gap-2 shadow-sm transition"
            >
              <Play className="w-4 h-4" />
              {loading ? 'Running Security Audit...' : 'Run Security Audit'}
            </button>
          </div>
        </div>
      </form>
    </div>
  );
};
