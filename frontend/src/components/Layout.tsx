import React from 'react';
import { ShieldCheck, Radar, KeyRound, FileText, LogOut } from 'lucide-react';
import type { AppPage } from '../types';

interface LayoutProps {
  analystName: string;
  currentPage: Exclude<AppPage, 'login'>;
  onNavigate: (page: Exclude<AppPage, 'login'>) => void;
  onLogout: () => void;
  findingsCount: number;
  children: React.ReactNode;
}

export const Layout: React.FC<LayoutProps> = ({
  analystName,
  currentPage,
  onNavigate,
  onLogout,
  findingsCount,
  children,
}) => {
  const navItems: { id: Exclude<AppPage, 'login'>; label: string; icon: React.ReactNode; badge?: number }[] = [
    { id: 'scan', label: 'New Scan', icon: <Radar className="w-4 h-4" /> },
    { id: 'jwt', label: 'JWT Inspector', icon: <KeyRound className="w-4 h-4" /> },
    {
      id: 'results',
      label: 'Results & Report',
      icon: <FileText className="w-4 h-4" />,
      badge: findingsCount > 0 ? findingsCount : undefined,
    },
  ];

  return (
    <div className="min-h-screen bg-[#F8FAFC] text-[#0F172A] flex flex-col">
      <header className="sticky top-0 z-30 bg-white/95 backdrop-blur border-b border-slate-200">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-xl bg-emerald-600 text-white flex items-center justify-center shadow-sm">
              <ShieldCheck className="w-5 h-5" />
            </div>
            <div>
              <span className="font-bold text-base tracking-tight text-slate-900">ClarityAPI</span>
              <span className="hidden sm:inline-block ml-2 text-xs px-2 py-0.5 rounded-full bg-emerald-50 text-emerald-700 font-medium border border-emerald-200">
                AppSec Auditor
              </span>
            </div>
          </div>

          <nav className="flex items-center gap-1.5">
            {navItems.map((item) => {
              const active = currentPage === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => onNavigate(item.id)}
                  className={`flex items-center gap-2 px-3.5 py-2 rounded-xl text-sm font-medium transition ${
                    active
                      ? 'bg-emerald-50 text-emerald-800 border border-emerald-200 shadow-xs'
                      : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900 border border-transparent'
                  }`}
                >
                  {item.icon}
                  <span className="hidden sm:inline">{item.label}</span>
                  {item.badge !== undefined && (
                    <span className="ml-0.5 px-1.5 py-0.5 text-xs rounded-full bg-emerald-600 text-white font-semibold">
                      {item.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>

          <div className="flex items-center gap-3">
            <span className="hidden md:inline text-sm text-slate-500">
              Hi, <strong className="text-slate-800 font-medium">{analystName}</strong>
            </span>
            <button
              onClick={onLogout}
              title="Sign out"
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-medium text-slate-600 hover:text-slate-900 hover:bg-slate-100 border border-slate-200 transition"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Sign out</span>
            </button>
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-6xl w-full mx-auto px-4 sm:px-6 py-8">
        {children}
      </main>
    </div>
  );
};
