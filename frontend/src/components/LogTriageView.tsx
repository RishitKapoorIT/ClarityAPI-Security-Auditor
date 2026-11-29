import React, { useState } from 'react';
import { Activity, Sparkles, Upload, ShieldAlert, AlertCircle, CheckCircle2 } from 'lucide-react';
import { apiClient } from '../api/client';
import type { LogTriageResponse, Severity } from '../types';

const SEVERITY_PILL: Record<Severity, string> = {
  high: 'bg-rose-50 text-rose-700 border-rose-200',
  medium: 'bg-amber-50 text-amber-800 border-amber-200',
  low: 'bg-sky-50 text-sky-700 border-sky-200',
  info: 'bg-slate-100 text-slate-700 border-slate-200',
  pass: 'bg-emerald-50 text-emerald-700 border-emerald-200',
};

export const LogTriageView: React.FC = () => {
  const [logContent, setLogContent] = useState('');
  const [result, setResult] = useState<LogTriageResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const handleLoadSample = async () => {
    setError('');
    try {
      const res = await apiClient.getSampleLog();
      setLogContent(res.log_content);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load sample log.');
    }
  };

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => setLogContent(String(reader.result || ''));
    reader.readAsText(file);
  };

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    if (!logContent.trim()) {
      setError('Paste or upload access logs first.');
      return;
    }
    setLoading(true);
    try {
      const res = await apiClient.triageLogs(logContent);
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Log triage failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900">API Log Triage &amp; Incident Response</h1>
          <p className="text-sm text-slate-600 mt-1">
            Analyze Nginx/API access logs for BOLA enumeration, brute-force spikes, and injection probes mapped to MITRE ATT&amp;CK.
          </p>
        </div>
        <button
          type="button"
          onClick={handleLoadSample}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-emerald-50 hover:bg-emerald-100 text-emerald-800 border border-emerald-200 text-sm font-semibold transition"
        >
          <Sparkles className="w-4 h-4 text-emerald-600" />
          Load Sample Attack Log
        </button>
      </div>

      {error && (
        <div className="rounded-xl bg-rose-50 border border-rose-200 px-4 py-3 text-sm text-rose-800 flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          {error}
        </div>
      )}

      <form
        onSubmit={handleAnalyze}
        className="bg-white rounded-2xl border border-slate-200 p-6 shadow-xs space-y-4"
      >
        <div className="flex items-center justify-between">
          <label className="text-xs font-semibold text-slate-700">
            Access Log Lines (Nginx / Apache / API Gateway)
          </label>
          <label className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-700 hover:text-emerald-600 cursor-pointer">
            <Upload className="w-3.5 h-3.5" />
            Upload .log / .txt
            <input type="file" accept=".log,.txt" onChange={handleFileUpload} className="hidden" />
          </label>
        </div>

        <textarea
          rows={7}
          value={logContent}
          onChange={(e) => setLogContent(e.target.value)}
          placeholder='192.168.1.45 - - [30/Nov/2026:02:10:01 +0000] "GET /api/users/101 HTTP/1.1" 200 412'
          className="w-full px-3.5 py-2.5 rounded-xl border border-slate-300 bg-slate-50/70 font-mono text-xs text-slate-900 focus:outline-none focus:ring-2 focus:ring-emerald-500/40"
        />

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={loading}
            className="px-5 py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-60 text-white font-semibold text-sm flex items-center gap-2 transition"
          >
            <Activity className="w-4 h-4" />
            {loading ? 'Analyzing Logs...' : 'Run IR Log Triage'}
          </button>
        </div>
      </form>

      {result && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <div className="bg-white rounded-2xl border border-slate-200 p-4 shadow-xs">
              <div className="text-xs text-slate-500">Parsed Lines</div>
              <div className="text-xl font-bold text-slate-900 mt-1">
                {result.summary.parsed_lines}/{result.summary.total_lines}
              </div>
            </div>
            <div className="bg-white rounded-2xl border border-slate-200 p-4 shadow-xs">
              <div className="text-xs text-slate-500">Incidents Detected</div>
              <div className="text-xl font-bold text-slate-900 mt-1">
                {result.summary.total_incidents}
              </div>
            </div>
            <div className="bg-white rounded-2xl border border-rose-200 p-4 shadow-xs">
              <div className="text-xs text-rose-700">High Severity</div>
              <div className="text-xl font-bold text-rose-700 mt-1">{result.summary.high}</div>
            </div>
            <div className="bg-white rounded-2xl border border-amber-200 p-4 shadow-xs">
              <div className="text-xs text-amber-700">Medium Severity</div>
              <div className="text-xl font-bold text-amber-700 mt-1">{result.summary.medium}</div>
            </div>
          </div>

          {result.incidents.length === 0 ? (
            <div className="bg-white rounded-2xl border border-emerald-200 p-8 text-center">
              <CheckCircle2 className="w-8 h-8 text-emerald-600 mx-auto mb-2" />
              <div className="font-semibold text-slate-900">No Suspicious Attack Patterns Found</div>
              <p className="text-xs text-slate-500 mt-1">
                Parsed {result.summary.parsed_lines} access log entries cleanly.
              </p>
            </div>
          ) : (
            result.incidents.map((inc) => (
              <div
                key={inc.id}
                className="bg-white rounded-2xl border border-slate-200 p-5 shadow-xs space-y-3"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`px-2.5 py-0.5 rounded-full text-xs font-semibold border uppercase ${SEVERITY_PILL[inc.severity]}`}
                    >
                      {inc.severity}
                    </span>
                    <span className="px-2.5 py-0.5 rounded-full text-xs font-semibold bg-emerald-50 text-emerald-800 border border-emerald-200">
                      MITRE {inc.mitre_id} • {inc.mitre_name}
                    </span>
                  </div>
                  <span className="text-xs font-mono text-slate-500">
                    Source IP: {inc.source_ip} ({inc.count} hits)
                  </span>
                </div>

                <h3 className="text-base font-semibold text-slate-900 flex items-center gap-2">
                  <ShieldAlert className="w-4 h-4 text-rose-600 shrink-0" />
                  {inc.title}
                </h3>
                <p className="text-sm text-slate-600">{inc.description}</p>

                {inc.sample_lines.length > 0 && (
                  <pre className="p-3 rounded-xl bg-slate-900 text-emerald-200 font-mono text-[11px] overflow-x-auto">
                    {inc.sample_lines.join('\n')}
                  </pre>
                )}

                <div className="rounded-xl bg-emerald-50/70 border border-emerald-200 p-3.5 space-y-1.5 text-xs text-emerald-950">
                  <div className="font-bold text-emerald-800">IR Response Playbook</div>
                  <div>
                    <strong>1. Containment:</strong> {inc.ir_playbook.containment}
                  </div>
                  <div>
                    <strong>2. Eradication:</strong> {inc.ir_playbook.eradication}
                  </div>
                  <div>
                    <strong>3. Verification:</strong> {inc.ir_playbook.verification}
                  </div>
                </div>
              </div>
            ))
          )}
        </div>
      )}
    </div>
  );
};
