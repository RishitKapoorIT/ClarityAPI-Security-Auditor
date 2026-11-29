import React, { useState } from 'react';
import { User, ExternalLink, Trash2, ShieldCheck, Calendar } from 'lucide-react';
import { deleteScanRecord, getUserScanRecords } from '../utils/storage';
import type { ScanResponse, StoredScanRecord, UserAccount } from '../types';

interface ProfileViewProps {
  user: UserAccount;
  onOpenReport: (scan: ScanResponse) => void;
  onStartScan: () => void;
}

export const ProfileView: React.FC<ProfileViewProps> = ({ user, onOpenReport, onStartScan }) => {
  const [records, setRecords] = useState<StoredScanRecord[]>(() =>
    getUserScanRecords(user.username)
  );

  const avgScore =
    records.length > 0
      ? Math.round(records.reduce((sum, r) => sum + r.scan.summary.score, 0) / records.length)
      : 100;

  const handleDelete = (id: string) => {
    deleteScanRecord(id);
    setRecords(getUserScanRecords(user.username));
  };

  return (
    <div className="space-y-6">
      {/* User Summary Card */}
      <div className="bg-white rounded-2xl border border-slate-200 p-6 shadow-xs flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div className="flex items-center gap-4">
          <div className="w-14 h-14 rounded-2xl bg-emerald-100 text-emerald-700 flex items-center justify-center">
            <User className="w-7 h-7" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-xl font-bold text-slate-900">{user.displayName}</h1>
              <span className="px-2.5 py-0.5 rounded-full text-xs font-semibold uppercase bg-emerald-50 text-emerald-700 border border-emerald-200">
                {user.role}
              </span>
            </div>
            <p className="text-xs text-slate-500 mt-0.5">
              @{user.username} • Last sign-in: {new Date(user.lastLoginAt).toLocaleString()}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-4">
          <div className="text-right">
            <div className="text-xs text-slate-500">Saved Audits</div>
            <div className="text-xl font-bold text-slate-900">{records.length}</div>
          </div>
          <div className="h-8 w-px bg-slate-200" />
          <div className="text-right">
            <div className="text-xs text-slate-500">Avg Score</div>
            <div className="text-xl font-bold text-emerald-700">{avgScore}/100</div>
          </div>
        </div>
      </div>

      {/* Saved Reports List */}
      <div className="bg-white rounded-2xl border border-slate-200 p-6 shadow-xs space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-lg font-semibold text-slate-900">Your Saved Audit Reports</h2>
          <button
            onClick={onStartScan}
            className="px-3.5 py-1.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold transition"
          >
            + New Audit
          </button>
        </div>

        {records.length === 0 ? (
          <div className="text-center py-10 text-slate-500 text-sm">
            <ShieldCheck className="w-9 h-9 text-emerald-500 mx-auto mb-2" />
            No saved reports yet. Run a scan to automatically save it to your profile!
          </div>
        ) : (
          <div className="divide-y divide-slate-100">
            {records.map((rec) => (
              <div
                key={rec.id}
                className="py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
              >
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-sm font-semibold text-slate-900">
                      {rec.scan.base_url}
                    </span>
                    <span className="px-2 py-0.5 rounded-full text-xs font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200">
                      Score {rec.scan.summary.score}/100
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-3 text-xs text-slate-500 mt-1">
                    <span className="inline-flex items-center gap-1">
                      <Calendar className="w-3.5 h-3.5" />
                      {new Date(rec.savedAt).toLocaleString()}
                    </span>
                    <span className="text-rose-700 font-medium">{rec.scan.summary.high} High</span>
                    <span className="text-amber-700 font-medium">
                      {rec.scan.summary.medium} Med
                    </span>
                    <span className="text-sky-700 font-medium">{rec.scan.summary.low} Low</span>
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    onClick={() => onOpenReport(rec.scan)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-emerald-50 hover:bg-emerald-100 text-emerald-800 border border-emerald-200 text-xs font-semibold transition"
                  >
                    <ExternalLink className="w-3.5 h-3.5" />
                    Open Report
                  </button>
                  <button
                    onClick={() => handleDelete(rec.id)}
                    title="Delete saved report"
                    className="p-2 rounded-xl text-slate-400 hover:text-rose-600 hover:bg-rose-50 transition"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
