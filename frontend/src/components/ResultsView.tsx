import React, { useState } from 'react';
import { Download, Copy, Check, ShieldAlert, FileText, ChevronDown, ChevronUp } from 'lucide-react';
import { apiClient } from '../api/client';
import type { ScanResponse, Severity } from '../types';

interface ResultsViewProps {
  scan: ScanResponse | null;
  onGoToScan: () => void;
}

const SEVERITY_PILL: Record<Severity, string> = {
  high: 'bg-rose-50 text-rose-700 border-rose-200',
  medium: 'bg-amber-50 text-amber-800 border-amber-200',
  low: 'bg-sky-50 text-sky-700 border-sky-200',
  info: 'bg-slate-100 text-slate-700 border-slate-200',
  pass: 'bg-emerald-50 text-emerald-700 border-emerald-200',
};

export const ResultsView: React.FC<ResultsViewProps> = ({ scan, onGoToScan }) => {
  const [filter, setFilter] = useState<'all' | Severity>('all');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [openPlaybooks, setOpenPlaybooks] = useState<Record<string, boolean>>({});

  if (!scan) {
    return (
      <div className="bg-white rounded-2xl border border-slate-200 p-12 text-center shadow-xs">
        <ShieldAlert className="w-10 h-10 text-emerald-600 mx-auto mb-3" />
        <h2 className="text-lg font-semibold text-slate-900">No Scan Results Yet</h2>
        <p className="text-sm text-slate-600 mt-1 mb-5">
          Run an API security audit first to view findings, MITRE ATT&amp;CK tags, and IR playbooks.
        </p>
        <button
          onClick={onGoToScan}
          className="px-5 py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-semibold transition"
        >
          Start a New Scan
        </button>
      </div>
    );
  }

  const filtered =
    filter === 'all' ? scan.findings : scan.findings.filter((f) => f.severity === filter);

  const mitreTechniques = Array.from(
    new Map(
      scan.findings
        .filter((f) => f.mitre_id && f.severity !== 'pass')
        .map((f) => [f.mitre_id!, `${f.mitre_id} • ${f.mitre_name || ''}`])
    ).entries()
  );

  const handleCopy = (id: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1500);
  };

  const handleDownloadJson = () => {
    const blob = new Blob([JSON.stringify(scan, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `clarity-report-${scan.scan_id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleDownloadMarkdown = async () => {
    const md = await apiClient.exportMarkdown(scan);
    const blob = new Blob([md], { type: 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `clarity-report-${scan.scan_id}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900">Security Audit Report</h1>
          <p className="text-sm text-slate-600 mt-0.5">
            Target: <span className="font-mono text-slate-800">{scan.base_url}</span> • ID:{' '}
            <span className="font-mono">{scan.scan_id}</span>
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={handleDownloadMarkdown}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-white hover:bg-slate-50 border border-slate-300 text-slate-700 text-xs font-semibold transition"
          >
            <FileText className="w-4 h-4 text-emerald-600" />
            Export Markdown
          </button>
          <button
            onClick={handleDownloadJson}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold transition"
          >
            <Download className="w-4 h-4" />
            Export JSON
          </button>
        </div>
      </div>

      {/* Summary Cards */}
      <div className="grid grid-cols-2 sm:grid-cols-6 gap-3">
        <div className="col-span-2 sm:col-span-1 bg-white rounded-2xl border border-emerald-200 p-4 shadow-xs">
          <div className="text-xs font-medium text-slate-500">Hygiene Score</div>
          <div className="text-2xl font-bold text-emerald-700 mt-1">{scan.summary.score}/100</div>
        </div>
        {(
          [
            ['High', scan.summary.high, 'text-rose-700'],
            ['Medium', scan.summary.medium, 'text-amber-700'],
            ['Low', scan.summary.low, 'text-sky-700'],
            ['Info', scan.summary.info, 'text-slate-700'],
            ['Passed', scan.summary.passed, 'text-emerald-700'],
          ] as const
        ).map(([label, count, color]) => (
          <div key={label} className="bg-white rounded-2xl border border-slate-200 p-4 shadow-xs">
            <div className="text-xs font-medium text-slate-500">{label}</div>
            <div className={`text-2xl font-bold mt-1 ${color}`}>{count}</div>
          </div>
        ))}
      </div>

      {/* MITRE ATT&CK Coverage Strip */}
      {mitreTechniques.length > 0 && (
        <div className="bg-white rounded-2xl border border-slate-200 p-4 shadow-xs">
          <div className="text-xs font-semibold text-slate-700 mb-2">
            MITRE ATT&amp;CK Techniques Observed
          </div>
          <div className="flex flex-wrap gap-2">
            {mitreTechniques.map(([id, label]) => (
              <span
                key={id}
                className="px-2.5 py-1 rounded-lg bg-emerald-50 text-emerald-800 border border-emerald-200 text-xs font-semibold"
              >
                {label}
              </span>
            ))}
          </div>
        </div>
      )}

      {/* Filter Pills */}
      <div className="flex flex-wrap gap-2">
        {(['all', 'high', 'medium', 'low', 'info', 'pass'] as const).map((sev) => (
          <button
            key={sev}
            onClick={() => setFilter(sev)}
            className={`px-3.5 py-1.5 rounded-full text-xs font-semibold capitalize border transition ${
              filter === sev
                ? 'bg-emerald-600 text-white border-emerald-600'
                : 'bg-white text-slate-600 border-slate-200 hover:bg-slate-50'
            }`}
          >
            {sev}
          </button>
        ))}
      </div>

      {/* Findings List */}
      <div className="space-y-4">
        {filtered.map((f) => {
          const isOpen = !!openPlaybooks[f.id];
          return (
            <div
              key={f.id}
              className="bg-white rounded-2xl border border-slate-200 p-5 shadow-xs space-y-3"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`px-2.5 py-0.5 rounded-full text-xs font-semibold border uppercase ${SEVERITY_PILL[f.severity]}`}
                  >
                    {f.severity}
                  </span>
                  <span className="text-xs font-medium text-slate-600 bg-slate-100 px-2.5 py-0.5 rounded-full">
                    {f.category}
                  </span>
                  {f.owasp_category && (
                    <span className="text-xs font-medium text-sky-800 bg-sky-50 border border-sky-200 px-2.5 py-0.5 rounded-full">
                      {f.owasp_category}
                    </span>
                  )}
                  {f.mitre_id && (
                    <span className="text-xs font-semibold text-emerald-800 bg-emerald-50 border border-emerald-200 px-2.5 py-0.5 rounded-full">
                      MITRE {f.mitre_id}
                    </span>
                  )}
                </div>
                <span className="text-xs font-mono text-slate-500">{f.endpoint}</span>
              </div>

              <h3 className="text-base font-semibold text-slate-900">{f.title}</h3>
              <p className="text-sm text-slate-600 leading-relaxed">{f.description}</p>

              {f.evidence && (
                <div className="text-xs font-mono bg-slate-50 border border-slate-200 rounded-xl px-3.5 py-2.5 text-slate-700 overflow-x-auto">
                  <strong>Evidence:</strong> {f.evidence}
                </div>
              )}

              <div className="text-xs text-emerald-900 bg-emerald-50 border border-emerald-200 rounded-xl px-3.5 py-2.5">
                <strong>Remediation:</strong> {f.remediation}
              </div>

              {f.ir_playbook && (
                <div className="rounded-xl border border-slate-200 bg-slate-50/70">
                  <button
                    type="button"
                    onClick={() =>
                      setOpenPlaybooks((prev) => ({ ...prev, [f.id]: !prev[f.id] }))
                    }
                    className="w-full px-3.5 py-2 flex items-center justify-between text-xs font-semibold text-slate-800"
                  >
                    <span>IR Response Playbook (Containment • Eradication • Verification)</span>
                    {isOpen ? (
                      <ChevronUp className="w-4 h-4 text-slate-500" />
                    ) : (
                      <ChevronDown className="w-4 h-4 text-slate-500" />
                    )}
                  </button>
                  {isOpen && (
                    <div className="px-3.5 pb-3 pt-1 space-y-1.5 text-xs text-slate-700 border-t border-slate-200">
                      <div>
                        <strong className="text-emerald-800">1. Containment:</strong>{' '}
                        {f.ir_playbook.containment}
                      </div>
                      <div>
                        <strong className="text-emerald-800">2. Eradication:</strong>{' '}
                        {f.ir_playbook.eradication}
                      </div>
                      <div>
                        <strong className="text-emerald-800">3. Verification:</strong>{' '}
                        {f.ir_playbook.verification}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {f.curl_poc && (
                <div className="relative bg-slate-900 text-emerald-200 rounded-xl p-3.5 font-mono text-xs overflow-x-auto">
                  <button
                    onClick={() => handleCopy(f.id, f.curl_poc)}
                    className="absolute right-2.5 top-2.5 px-2 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 inline-flex items-center gap-1 text-[11px]"
                  >
                    {copiedId === f.id ? (
                      <>
                        <Check className="w-3 h-3 text-emerald-400" />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy className="w-3 h-3" />
                        Copy curl
                      </>
                    )}
                  </button>
                  <pre className="pr-20 whitespace-pre-wrap break-all">{f.curl_poc}</pre>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
};
