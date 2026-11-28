import React, { useState } from 'react';
import { KeyRound, Search, Sparkles, AlertCircle } from 'lucide-react';
import { apiClient } from '../api/client';
import type { JwtAuditResponse, Severity } from '../types';

const SAMPLE_WEAK_JWT =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIiwidXNlcm5hbWUiOiJhbGljZSIsInBhc3N3b3JkIjoicGxhaW4xMjMifQ.8bQ2qL9bY9L2uJ8f9h5zF4uQ1g1T3f9g2K8t4H7y1M0';

const SEVERITY_BADGE: Record<Severity, string> = {
  high: 'bg-rose-50 text-rose-700 border-rose-200',
  medium: 'bg-amber-50 text-amber-800 border-amber-200',
  low: 'bg-sky-50 text-sky-700 border-sky-200',
  info: 'bg-slate-100 text-slate-700 border-slate-200',
  pass: 'bg-emerald-50 text-emerald-700 border-emerald-200',
};

export const JwtInspector: React.FC = () => {
  const [token, setToken] = useState('');
  const [targetUrl, setTargetUrl] = useState('');
  const [result, setResult] = useState<JwtAuditResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const handleAudit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    if (!token.trim()) {
      setError('Paste a JWT token to inspect.');
      return;
    }
    setLoading(true);
    try {
      const res = await apiClient.auditJwt({
        token: token.trim(),
        target_url: targetUrl.trim() || undefined,
        check_weak_secrets: true,
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'JWT audit failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900">JWT Security Inspector</h1>
          <p className="text-sm text-slate-600 mt-1">
            Decode headers and claims, detect weak dev secrets, and optionally probe an endpoint.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setToken(SAMPLE_WEAK_JWT)}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-emerald-50 hover:bg-emerald-100 text-emerald-800 border border-emerald-200 text-sm font-semibold transition"
        >
          <Sparkles className="w-4 h-4 text-emerald-600" />
          Load Sample JWT
        </button>
      </div>

      {error && (
        <div className="rounded-xl bg-rose-50 border border-rose-200 px-4 py-3 text-sm text-rose-800 flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          {error}
        </div>
      )}

      <form
        onSubmit={handleAudit}
        className="bg-white rounded-2xl border border-slate-200 p-6 shadow-xs space-y-4"
      >
        <div>
          <label className="block text-xs font-semibold text-slate-700 mb-1.5">
            JWT Token (with or without &quot;Bearer &quot;)
          </label>
          <textarea
            rows={4}
            value={token}
            onChange={(e) => setToken(e.target.value)}
            placeholder="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
            className="w-full px-3.5 py-2.5 rounded-xl border border-slate-300 bg-slate-50/70 font-mono text-xs text-slate-900 focus:outline-none focus:ring-2 focus:ring-emerald-500/40"
          />
        </div>

        <div className="grid sm:grid-cols-3 gap-4 items-end">
          <div className="sm:col-span-2">
            <label className="block text-xs font-semibold text-slate-700 mb-1.5">
              Optional Target URL for Active Signature Probe
            </label>
            <input
              type="url"
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder="http://localhost:8001/users/1"
              className="w-full px-3.5 py-2.5 rounded-xl border border-slate-300 bg-white text-sm text-slate-900 focus:outline-none focus:ring-2 focus:ring-emerald-500/40"
            />
          </div>
          <button
            type="submit"
            disabled={loading}
            className="py-2.5 px-4 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-60 text-white font-semibold text-sm flex items-center justify-center gap-2 shadow-sm transition"
          >
            <Search className="w-4 h-4" />
            {loading ? 'Analyzing...' : 'Inspect JWT'}
          </button>
        </div>
      </form>

      {result && (
        <div className="space-y-6">
          <div className="grid md:grid-cols-2 gap-6">
            <div className="bg-white rounded-2xl border border-slate-200 p-5 shadow-xs">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 mb-3">
                <KeyRound className="w-4 h-4 text-emerald-600" />
                Decoded Header
              </div>
              <pre className="p-3.5 rounded-xl bg-slate-50 border border-slate-200 font-mono text-xs text-slate-800 overflow-x-auto">
                {JSON.stringify(result.header, null, 2)}
              </pre>
            </div>

            <div className="bg-white rounded-2xl border border-slate-200 p-5 shadow-xs">
              <div className="flex items-center justify-between mb-3">
                <span className="text-sm font-semibold text-slate-900">Decoded Payload</span>
                {result.expires_at && (
                  <span className="text-xs text-slate-500">
                    Exp: {new Date(result.expires_at).toLocaleString()}
                  </span>
                )}
              </div>
              <pre className="p-3.5 rounded-xl bg-slate-50 border border-slate-200 font-mono text-xs text-slate-800 overflow-x-auto">
                {JSON.stringify(result.payload, null, 2)}
              </pre>
            </div>
          </div>

          <div className="space-y-3">
            <h2 className="text-lg font-semibold text-slate-900">
              Security Checks ({result.findings.length})
            </h2>
            {result.findings.map((f) => (
              <div
                key={f.id}
                className="bg-white rounded-2xl border border-slate-200 p-5 shadow-xs space-y-2"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="font-semibold text-slate-900">{f.title}</h3>
                  <span
                    className={`px-2.5 py-0.5 rounded-full text-xs font-semibold border uppercase ${SEVERITY_BADGE[f.severity]}`}
                  >
                    {f.severity}
                  </span>
                </div>
                <p className="text-sm text-slate-600">{f.description}</p>
                {f.evidence && (
                  <div className="text-xs font-mono bg-slate-50 border border-slate-200 rounded-lg px-3 py-2 text-slate-700">
                    Evidence: {f.evidence}
                  </div>
                )}
                <p className="text-xs text-emerald-800 bg-emerald-50 border border-emerald-200 rounded-lg px-3 py-2">
                  <strong>Fix:</strong> {f.remediation}
                </p>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
