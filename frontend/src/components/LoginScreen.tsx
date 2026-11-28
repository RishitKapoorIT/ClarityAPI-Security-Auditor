import React, { useState } from 'react';
import { ShieldCheck, ArrowRight, Sparkles, Lock } from 'lucide-react';

interface LoginScreenProps {
  onLogin: (analystName: string) => void;
}

export const LoginScreen: React.FC<LoginScreenProps> = ({ onLogin }) => {
  const [name, setName] = useState('Rishit');
  const [passcode, setPasscode] = useState('clarity-audit');
  const [error, setError] = useState('');

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) {
      setError('Please enter your name or workspace alias.');
      return;
    }
    if (!passcode.trim()) {
      setError('Please enter a workspace passcode.');
      return;
    }
    onLogin(name.trim());
  };

  return (
    <div className="min-h-screen bg-[#0B1410] text-white flex items-center justify-center p-6 relative overflow-hidden">
      {/* Subtle soothing emerald glow */}
      <div className="pointer-events-none absolute -top-32 -left-32 w-96 h-96 rounded-full bg-emerald-500/15 blur-3xl" />
      <div className="pointer-events-none absolute -bottom-32 -right-32 w-96 h-96 rounded-full bg-emerald-400/10 blur-3xl" />

      <div className="w-full max-w-4xl grid md:grid-cols-2 rounded-3xl overflow-hidden border border-emerald-900/60 bg-[#101D17] shadow-2xl">
        {/* Left brand panel */}
        <div className="p-8 md:p-10 flex flex-col justify-between bg-gradient-to-br from-[#0F241A] to-[#0B1410] border-b md:border-b-0 md:border-r border-emerald-900/50">
          <div>
            <div className="inline-flex items-center gap-2.5 px-3.5 py-1.5 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 text-xs font-medium mb-8">
              <Sparkles className="w-3.5 h-3.5" />
              API &amp; JWT Security Auditor
            </div>

            <div className="flex items-center gap-3 mb-4">
              <div className="w-11 h-11 rounded-2xl bg-emerald-500 flex items-center justify-center text-[#0B1410] shadow-lg shadow-emerald-500/20">
                <ShieldCheck className="w-6 h-6" />
              </div>
              <h1 className="text-2xl font-bold tracking-tight text-white">ClarityAPI</h1>
            </div>

            <p className="text-emerald-100/80 text-sm leading-relaxed mt-3">
              A calm, readable workspace to audit REST APIs, inspect JWT tokens, test BOLA/IDOR
              boundaries, and export actionable security reports.
            </p>
          </div>

          <div className="mt-8 pt-6 border-t border-emerald-900/60 space-y-2.5 text-xs text-emerald-200/70">
            <div className="flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-emerald-400" />
              OpenAPI 3.0 &amp; Swagger spec discovery
            </div>
            <div className="flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-emerald-400" />
              JWT claim, secret &amp; alg:none verification
            </div>
            <div className="flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-emerald-400" />
              Authorized staging &amp; local demo target support
            </div>
          </div>
        </div>

        {/* Right sign-in panel */}
        <div className="p-8 md:p-10 flex flex-col justify-center bg-[#0D1712]">
          <h2 className="text-xl font-semibold text-white">Welcome back</h2>
          <p className="text-sm text-emerald-100/60 mt-1 mb-6">
            Sign in to open the bright audit dashboard.
          </p>

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-emerald-200/80 mb-1.5">
                Analyst Name
              </label>
              <input
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Your name"
                className="w-full px-4 py-2.5 rounded-xl bg-[#0B1410] border border-emerald-800/70 text-white placeholder-emerald-200/30 text-sm focus:outline-none focus:ring-2 focus:ring-emerald-500/60 focus:border-emerald-400"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-emerald-200/80 mb-1.5">
                Workspace Passcode
              </label>
              <div className="relative">
                <Lock className="w-4 h-4 text-emerald-400/60 absolute left-3.5 top-3" />
                <input
                  type="password"
                  value={passcode}
                  onChange={(e) => setPasscode(e.target.value)}
                  placeholder="Enter passcode"
                  className="w-full pl-10 pr-4 py-2.5 rounded-xl bg-[#0B1410] border border-emerald-800/70 text-white placeholder-emerald-200/30 text-sm focus:outline-none focus:ring-2 focus:ring-emerald-500/60 focus:border-emerald-400"
                />
              </div>
              <p className="text-[11px] text-emerald-200/50 mt-1.5">
                Local workspace gate — pre-filled for quick access.
              </p>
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
              Enter Workspace
              <ArrowRight className="w-4 h-4" />
            </button>
          </form>
        </div>
      </div>
    </div>
  );
};
