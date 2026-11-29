import React from 'react';
import { Users, Globe, ShieldAlert, BarChart3 } from 'lucide-react';
import { getAllScanRecords, getUsers } from '../utils/storage';

export const AdminView: React.FC = () => {
  const users = getUsers();
  const scans = getAllScanRecords();

  const totalSites = scans.length;
  const totalFindings = scans.reduce((s, r) => s + r.scan.findings.length, 0);
  const totalHigh = scans.reduce((s, r) => s + r.scan.summary.high, 0);

  const categoryCounts: Record<string, number> = {};
  for (const rec of scans) {
    for (const f of rec.scan.findings) {
      if (f.severity !== 'pass') {
        categoryCounts[f.category] = (categoryCounts[f.category] || 0) + 1;
      }
    }
  }
  const sortedCategories = Object.entries(categoryCounts).sort((a, b) => b[1] - a[1]);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-900">Admin Security Telemetry</h1>
        <p className="text-sm text-slate-600 mt-1">
          Overview of all workspace users, audited targets, and vulnerability types discovered.
        </p>
      </div>

      {/* KPI Row */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
        <div className="bg-white rounded-2xl border border-slate-200 p-4 shadow-xs">
          <div className="flex items-center gap-2 text-xs text-slate-500">
            <Users className="w-4 h-4 text-emerald-600" />
            Registered Users
          </div>
          <div className="text-2xl font-bold text-slate-900 mt-1">{users.length}</div>
        </div>
        <div className="bg-white rounded-2xl border border-slate-200 p-4 shadow-xs">
          <div className="flex items-center gap-2 text-xs text-slate-500">
            <Globe className="w-4 h-4 text-emerald-600" />
            Sites / APIs Checked
          </div>
          <div className="text-2xl font-bold text-slate-900 mt-1">{totalSites}</div>
        </div>
        <div className="bg-white rounded-2xl border border-slate-200 p-4 shadow-xs">
          <div className="flex items-center gap-2 text-xs text-slate-500">
            <BarChart3 className="w-4 h-4 text-emerald-600" />
            Total Findings
          </div>
          <div className="text-2xl font-bold text-slate-900 mt-1">{totalFindings}</div>
        </div>
        <div className="bg-white rounded-2xl border border-rose-200 p-4 shadow-xs">
          <div className="flex items-center gap-2 text-xs text-rose-700">
            <ShieldAlert className="w-4 h-4" />
            High-Severity Alerts
          </div>
          <div className="text-2xl font-bold text-rose-700 mt-1">{totalHigh}</div>
        </div>
      </div>

      {/* User Activity Table */}
      <div className="bg-white rounded-2xl border border-slate-200 p-6 shadow-xs overflow-x-auto">
        <h2 className="text-lg font-semibold text-slate-900 mb-4">User Audit Activity</h2>
        <table className="w-full text-left text-sm">
          <thead>
            <tr className="border-b border-slate-200 text-xs text-slate-500 uppercase">
              <th className="py-2.5 pr-4">User</th>
              <th className="py-2.5 pr-4">Role</th>
              <th className="py-2.5 pr-4">Last Login</th>
              <th className="py-2.5 pr-4">Sites Checked</th>
              <th className="py-2.5 pr-4">Issues Found (H / M / L)</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {users.map((u) => {
              const userScans = scans.filter((s) => s.username === u.username);
              const high = userScans.reduce((s, r) => s + r.scan.summary.high, 0);
              const med = userScans.reduce((s, r) => s + r.scan.summary.medium, 0);
              const low = userScans.reduce((s, r) => s + r.scan.summary.low, 0);
              return (
                <tr key={u.username}>
                  <td className="py-3 pr-4">
                    <div className="font-semibold text-slate-900">{u.displayName}</div>
                    <div className="text-xs text-slate-500">@{u.username}</div>
                  </td>
                  <td className="py-3 pr-4">
                    <span className="px-2 py-0.5 rounded-full text-xs font-semibold bg-slate-100 text-slate-700 uppercase">
                      {u.role}
                    </span>
                  </td>
                  <td className="py-3 pr-4 text-xs text-slate-600">
                    {new Date(u.lastLoginAt).toLocaleString()}
                  </td>
                  <td className="py-3 pr-4 font-semibold text-slate-900">{userScans.length}</td>
                  <td className="py-3 pr-4 text-xs">
                    <span className="text-rose-700 font-semibold">{high} H</span> /{' '}
                    <span className="text-amber-700 font-semibold">{med} M</span> /{' '}
                    <span className="text-sky-700 font-semibold">{low} L</span>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {/* Vulnerability Category Breakdown */}
      <div className="bg-white rounded-2xl border border-slate-200 p-6 shadow-xs space-y-4">
        <h2 className="text-lg font-semibold text-slate-900">Error &amp; Vulnerability Breakdown</h2>
        {sortedCategories.length === 0 ? (
          <p className="text-sm text-slate-500">
            No scan findings recorded yet. Run an audit to populate category analytics.
          </p>
        ) : (
          <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-3">
            {sortedCategories.map(([cat, count]) => (
              <div
                key={cat}
                className="flex items-center justify-between p-3.5 rounded-xl bg-slate-50 border border-slate-200"
              >
                <span className="text-sm font-medium text-slate-800">{cat}</span>
                <span className="px-2.5 py-0.5 rounded-full bg-emerald-100 text-emerald-800 text-xs font-bold">
                  {count}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
