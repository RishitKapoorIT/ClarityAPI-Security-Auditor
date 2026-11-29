import React from 'react';
import {
  ShieldCheck,
  Radar,
  KeyRound,
  Activity,
  FileText,
  User,
  Shield,
  LogOut,
} from 'lucide-react';
import type { AppPage, UserAccount } from '../types';

interface LayoutProps {
  user: UserAccount;
  currentPage: Exclude<AppPage, 'login'>;
  onNavigate: (page: Exclude<AppPage, 'login'>) => void;
  onLogout: () => void;
  findingsCount: number;
  children: React.ReactNode;
}

export const Layout: React.FC<LayoutProps> = ({
  user,
  currentPage,
  onNavigate,
  onLogout,
  findingsCount,
  children,
}) => {
  const navItems: {
    id: Exclude<AppPage, 'login'>;
    label: string;
    icon: React.ReactNode;
    badge?: number;
  }[] = [
    { id: 'scan', label: 'New Scan', icon: <Radar className="w-4 h-4" /> },
    { id: 'jwt', label: 'JWT Inspector', icon: <KeyRound className="w-4 h-4" /> },
    { id: 'logs', label: 'Log Triage', icon: <Activity className="w-4 h-4" /> },
    {
      id: 'results',
      label: 'Results',
      icon: <FileText className="w-4 h-4" />,
      badge: findingsCount > 0 ? findingsCount : undefined,
    },
    { id: 'profile', label: 'Profile', icon: <User className="w-4 h-4" /> },
  ];

  if (user.role === 'admin') {
    navItems.push({ id: 'admin', label: 'Admin', icon: <Shield className="w-4 h-4" /> });
  }

  return (
    <div className="min-h-screen bg-[#F8FAFC] text-[#0F172A] flex flex-col">
      <header className="sticky top-0 z-30 bg-white/95 backdrop-blur border-b border-slate-200">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 shrink-0">
            <div className="w-9 h-9 rounded-xl bg-emerald-600 text-white flex items-center justify-center shadow-sm">
              <ShieldCheck className="w-5 h-5" />
            </div>
            <span className="font-bold text-base tracking-tight text-slate-900">ClarityAPI</span>
          </div>

          <nav className="flex items-center gap-1 overflow-x-auto">
            {navItems.map((item) => {
              const active = currentPage === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => onNavigate(item.id)}
                  className={`flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs sm:text-sm font-medium whitespace-nowrap transition ${
                    active
                      ? 'bg-emerald-50 text-emerald-800 border border-emerald-200 shadow-xs'
                      : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900 border border-transparent'
                  }`}
                >
                  {item.icon}
                  <span className="hidden md:inline">{item.label}</span>
                  {item.badge !== undefined && (
                    <span className="ml-0.5 px-1.5 py-0.5 text-[11px] rounded-full bg-emerald-600 text-white font-semibold">
                      {item.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>

          <div className="flex items-center gap-2.5 shrink-0">
            <span className="hidden lg:inline text-xs text-slate-500">
              <strong className="text-slate-800 font-medium">{user.displayName}</strong>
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

      <main className="flex-1 max-w-6xl w-full mx-auto px-4 sm:px-6 py-8">{children}</main>
    </div>
  );
};
