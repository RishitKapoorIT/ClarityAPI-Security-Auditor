import React, { useState } from 'react';
import { Play, FileCode2, Users, CheckSquare, Sparkles, AlertCircle } from 'lucide-react';
import { apiClient } from '../api/client';
import type { EndpointSpec, ScanResponse } from '../types';

interface ScanSetupProps {
  onScanComplete: (result: ScanResponse) => void;
}

const DEMO_OPENAPI = JSON.stringify(
  {
    openapi: '3.0.0',
    info: { title: 'DemoShop Practice API', version: '1.0.0' },
    servers: [{ url: 'http://localhost:8001' }],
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
  const [baseUrl, setBaseUrl] = useState('http://localhost:8001');
  const [openapiSpec, setOpenapiSpec] = useState('');
  const [parsedEndpoints, setParsedEndpoints] = useState<EndpointSpec[]>([]);
  const [userAToken, setUserAToken] = useState('');
  const [userBToken, setUserBToken] = useState('');
  const [runJwt, setRunJwt] = useState(true);
  const [runBola, setRunBola] = useState(true);
  const [runHygiene, setRunHygiene] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [statusMsg, setStatusMsg] = useState('');

  const handleLoadDemo = async () => {
    setError('');
    setBaseUrl('http://localhost:8001');
    setOpenapiSpec(DEMO_OPENAPI);
    try {
      const parsed = await apiClient.parseOpenApi(DEMO_OPENAPI);
      setParsedEndpoints(parsed.endpoints);
      setStatusMsg('Loaded DemoShop OpenAPI spec.');
    } catch {
      setStatusMsg('Loaded DemoShop spec text.');
    }

    try {
      const res = await fetch('http://localhost:8001/demo-tokens');
      if (res.ok) {
        const toks = await res.json();
        setUserAToken(toks.user_a_token || '');
        setUserBToken(toks.user_b_token || '');
        setStatusMsg('Loaded DemoShop spec + live User A & User B tokens from port 8001!');
      }
    } catch {
      // Demo target may not be running yet; that's fine
    }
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
    setLoading(true);
    try {
      const result = await apiClient.runScan({
        base_url: baseUrl.trim(),
        openapi_spec: openapiSpec.trim() || undefined,
        endpoints: parsedEndpoints,
        user_a_token: userAToken.trim() || undefined,
        user_b_token: userBToken.trim() || undefined,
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
            Configure an authorized target URL, optional OpenAPI spec, and test tokens.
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
                Target Base URL
              </label>
              <input
                type="url"
                value={baseUrl}
                onChange={(e) => setBaseUrl(e.target.value)}
                placeholder="https://staging-api.example.com"
                className="w-full px-3.5 py-2.5 rounded-xl border border-slate-300 bg-white text-slate-900 text-sm focus:outline-none focus:ring-2 focus:ring-emerald-500/40 focus:border-emerald-500"
              />
            </div>

            <div>
              <div className="flex items-center justify-between mb-1.5">
                <label className="text-xs font-semibold text-slate-700">
                  OpenAPI / Swagger JSON or YAML (Optional)
                </label>
                <button
                  type="button"
                  onClick={handleParseSpec}
                  className="text-xs font-semibold text-emerald-700 hover:text-emerald-600"
                >
                  Parse Endpoints
                </button>
              </div>
              <textarea
                rows={7}
                value={openapiSpec}
                onChange={(e) => setOpenapiSpec(e.target.value)}
                placeholder="Paste OpenAPI 3.0 JSON or YAML here..."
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

          {/* Auth Tokens Card */}
          <div className="bg-white rounded-2xl border border-slate-200 p-6 shadow-xs space-y-4">
            <div className="flex items-center gap-2 text-slate-900 font-semibold">
              <Users className="w-5 h-5 text-emerald-600" />
              Test Tokens for BOLA / IDOR &amp; JWT Checks
            </div>
            <p className="text-xs text-slate-600">
              Provide two test user JWTs to detect cross-user object access (BOLA/IDOR).
            </p>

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
                <div className="text-sm font-medium text-slate-900">BOLA / IDOR &amp; Auth</div>
                <div className="text-xs text-slate-500">
                  Compares Unauthenticated, User A, and User B responses on resource routes.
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
