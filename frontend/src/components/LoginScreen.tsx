import React, { useState } from 'react';
import { ShieldCheck, ArrowRight, Sparkles, Lock, User, UserPlus, LogIn } from 'lucide-react';
import { authenticateUser, registerUser } from '../utils/storage';
import type { UserAccount } from '../types';

interface LoginScreenProps {
  onLogin: (user: UserAccount) => void;
}

const DEMO_ACCOUNTS = [
  { username: 'alice_sec', pass: 'alice123', label: 'Alice (AppSec)' },
  { username: 'bob_dev', pass: 'bob123', label: 'Bob (Backend Dev)' },
  { username: 'admin', pass: 'admin123', label: 'Admin (Rishit)' },
];

export const LoginScreen: React.FC<LoginScreenProps> = ({ onLogin }) => {
  const [mode, setMode] = useState<'signin' | 'register'>('signin');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [error, setError] = useState('');

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setError('');

    if (!username.trim() || !password) {
      setError('Please enter both username and password.');
      return;
    }

    if (mode === 'signin') {
      const user = authenticateUser(username, password);
      if (!user) {
        setError('Invalid username or password. Try a demo account below or create one.');
        return;
      }
      onLogin(user);
    } else {
      const res = registerUser(username, password, displayName);
      if (res.error || !res.user) {
        setError(res.error || 'Registration failed.');
        return;
      }
      onLogin(res.user);
    }
  };

  const fillDemo = (u: string, p: string) => {
    setMode('signin');
    setUsername(u);
    setPassword(p);
    setError('');
  };

  return (
    <div className="min-h-screen bg-[#0B1410] text-white flex items-center justify-center p-6 relative overflow-hidden">
      <div className="pointer-events-none absolute -top-32 -left-32 w-96 h-96 rounded-full bg-emerald-500/15 blur-3xl" />
      <div className="pointer-events-none absolute -bottom-32 -right-32 w-96 h-96 rounded-full bg-emerald-400/10 blur-3xl" />

      <div className="w-full max-w-4xl grid md:grid-cols-2 rounded-3xl overflow-hidden border border-emerald-900/60 bg-[#101D17] shadow-2xl">
        {/* Left brand panel */}
        <div className="p-8 md:p-10 flex flex-col justify-between bg-gradient-to-br from-[#0F241A] to-[#0B1410] border-b md:border-b-0 md:border-r border-emerald-900/50">
          <div>
            <div className="inline-flex items-center gap-2.5 px-3.5 py-1.5 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 text-xs font-medium mb-8">
              <Sparkles className="w-3.5 h-3.5" />
              AppSec, MITRE ATT&amp;CK &amp; IR Workbench
            </div>

            <div className="flex items-center gap-3 mb-4">
              <div className="w-11 h-11 rounded-2xl bg-emerald-500 flex items-center justify-center text-[#0B1410] shadow-lg shadow-emerald-500/20">
                <ShieldCheck className="w-6 h-6" />
              </div>
              <h1 className="text-2xl font-bold tracking-tight text-white">ClarityAPI</h1>
            </div>

            <p className="text-emerald-100/80 text-sm leading-relaxed mt-3">
              Audit REST APIs, inspect JWT tokens, triage access logs against MITRE ATT&amp;CK, and
              save every security report in your profile.
            </p>
          </div>

          <div className="mt-8 pt-6 border-t border-emerald-900/60 space-y-2.5 text-xs text-emerald-200/70">
            <div className="flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-emerald-400" />
              OWASP API Top 10 &amp; MITRE ATT&amp;CK mapping
            </div>
            <div className="flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-emerald-400" />
              API Access Log Triage &amp; IR Playbooks
            </div>
            <div className="flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-emerald-400" />
              Built-in Live Demo Target &amp; Saved Reports
            </div>
          </div>
        </div>

        {/* Right sign-in / register panel */}
        <div className="p-8 md:p-10 flex flex-col justify-center bg-[#0D1712]">
          <div className="flex items-center gap-2 p-1 rounded-xl bg-[#0B1410] border border-emerald-900/60 mb-6">
            <button
              type="button"
              onClick={() => {
                setMode('signin');
                setError('');
              }}
              className={`flex-1 py-2 rounded-lg text-xs font-semibold flex items-center justify-center gap-1.5 transition ${
                mode === 'signin'
                  ? 'bg-emerald-500 text-[#0B1410]'
                  : 'text-emerald-200/70 hover:text-white'
              }`}
            >
              <LogIn className="w-3.5 h-3.5" />
              Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('register');
                setError('');
              }}
              className={`flex-1 py-2 rounded-lg text-xs font-semibold flex items-center justify-center gap-1.5 transition ${
                mode === 'register'
                  ? 'bg-emerald-500 text-[#0B1410]'
                  : 'text-emerald-200/70 hover:text-white'
              }`}
            >
              <UserPlus className="w-3.5 h-3.5" />
              Create Account
            </button>
          </div>

          <h2 className="text-xl font-semibold text-white">
            {mode === 'signin' ? 'Sign in to ClarityAPI' : 'Create your workspace account'}
          </h2>
          <p className="text-xs text-emerald-100/60 mt-1 mb-5">
            {mode === 'signin'
              ? 'Enter your credentials or pick a demo account below.'
              : 'Your saved scans and reports will be stored under your profile.'}
          </p>

          <form onSubmit={handleSubmit} className="space-y-3.5">
            {mode === 'register' && (
              <div>
                <label className="block text-xs font-medium text-emerald-200/80 mb-1">
                  Display Name
                </label>
                <input
                  type="text"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder="e.g., Alex Morgan"
                  className="w-full px-4 py-2.5 rounded-xl bg-[#0B1410] border border-emerald-800/70 text-white placeholder-emerald-200/30 text-sm focus:outline-none focus:ring-2 focus:ring-emerald-500/60"
                />
              </div>
            )}

            <div>
              <label className="block text-xs font-medium text-emerald-200/80 mb-1">
                Username
              </label>
              <div className="relative">
                <User className="w-4 h-4 text-emerald-400/60 absolute left-3.5 top-3" />
                <input
                  type="text"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="Enter username"
                  autoComplete="username"
                  className="w-full pl-10 pr-4 py-2.5 rounded-xl bg-[#0B1410] border border-emerald-800/70 text-white placeholder-emerald-200/30 text-sm focus:outline-none focus:ring-2 focus:ring-emerald-500/60"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-emerald-200/80 mb-1">
                Password
              </label>
              <div className="relative">
                <Lock className="w-4 h-4 text-emerald-400/60 absolute left-3.5 top-3" />
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter password"
                  autoComplete={mode === 'signin' ? 'current-password' : 'new-password'}
                  className="w-full pl-10 pr-4 py-2.5 rounded-xl bg-[#0B1410] border border-emerald-800/70 text-white placeholder-emerald-200/30 text-sm focus:outline-none focus:ring-2 focus:ring-emerald-500/60"
                />
              </div>
            </div>

            {error && (
              <div className="text-xs text-rose-300 bg-rose-950/50 border border-rose-800/60 rounded-lg px-3 py-2">
                {error}
              </div>
            )}

            <button
              type="submit"
              className="w-full mt-2 py-2.5 px-4 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-[#0B1410] font-semibold text-sm flex items-center justify-center gap-2 transition shadow-lg shadow-emerald-500/20"
            >
              {mode === 'signin' ? 'Sign In' : 'Create Account'}
              <ArrowRight className="w-4 h-4" />
            </button>
          </form>

          {/* Quick Demo Accounts */}
          <div className="mt-6 pt-5 border-t border-emerald-900/50">
            <p className="text-[11px] font-medium text-emerald-200/60 mb-2">
              Quick Demo Accounts (click to fill):
            </p>
            <div className="flex flex-wrap gap-2">
              {DEMO_ACCOUNTS.map((acc) => (
                <button
                  key={acc.username}
                  type="button"
                  onClick={() => fillDemo(acc.username, acc.pass)}
                  className="px-2.5 py-1.5 rounded-lg bg-[#0B1410] hover:bg-emerald-950/80 border border-emerald-800/60 text-[11px] text-emerald-300 transition"
                >
                  <span className="font-semibold">{acc.username}</span>
                  <span className="text-emerald-200/50 ml-1">({acc.label})</span>
                </button>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
