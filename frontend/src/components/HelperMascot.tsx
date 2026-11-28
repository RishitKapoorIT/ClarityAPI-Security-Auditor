import React, { useEffect, useRef, useState } from 'react';
import { MessageCircle, Sparkles, X, Pause, Play, ChevronRight } from 'lucide-react';
import type { AppPage } from '../types';

interface HelperMascotProps {
  currentPage: AppPage;
}

const PAGE_TIPS: Record<AppPage, { greeting: string; tips: string[] }> = {
  login: {
    greeting: "Hi! I'm Pip, your friendly security buddy!",
    tips: [
      'Sign in on the right to enter the bright ClarityAPI workspace!',
      'This login screen uses a calm forest-black & emerald theme—inside is bright and easy on the eyes.',
      'Once inside, I can bounce around and explain every security check in plain English!',
    ],
  },
  scan: {
    greeting: "Ready to audit an API! Let's keep it safe & clear.",
    tips: [
      'New here? Click "Load Demo Target" to safely test against our local practice API on port 8001!',
      'Paste an OpenAPI / Swagger JSON or YAML spec to auto-discover all your endpoints in one click.',
      'Add both User A and User B tokens so I can check if User B can peek at User A’s data (BOLA/IDOR)!',
      'Hygiene checks look for missing security headers, risky CORS settings, and accidental stack-trace leaks.',
    ],
  },
  jwt: {
    greeting: 'JWTs are like digital passes—let’s inspect one!',
    tips: [
      'Paste any JWT here to decode its Header and Payload safely right away.',
      'I check for "alg: none", missing expiration ("exp"), sensitive data like passwords, and weak dev secrets!',
      'Want to test a live endpoint? Add an optional Target URL to verify it rejects tampered signatures.',
    ],
  },
  results: {
    greeting: 'Here is your Security Report!',
    tips: [
      'High-severity findings need attention first—click any card to see how to fix it and a curl command to verify.',
      'Use the filter pills at the top to focus on High, Medium, Low, or Passed checks.',
      'You can export this entire report as Markdown or JSON to share with your team!',
    ],
  },
};

export const HelperMascot: React.FC<HelperMascotProps> = ({ currentPage }) => {
  const [hidden, setHidden] = useState(false);
  const [roaming, setRoaming] = useState(true);
  const [bubbleOpen, setBubbleOpen] = useState(true);
  const [tipIndex, setTipIndex] = useState(0);
  const [hovered, setHovered] = useState(false);

  const posRef = useRef({ x: 32, y: 120, vx: 1.15, vy: 0.85 });
  const [pos, setPos] = useState({ x: 32, y: 120 });

  useEffect(() => {
    setTipIndex(0);
    setBubbleOpen(true);
  }, [currentPage]);

  useEffect(() => {
    if (hidden || !roaming || hovered) return;
    const prefersReduced =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (prefersReduced) return;

    let frameId = 0;
    const step = () => {
      const maxW = Math.max(120, window.innerWidth - 110);
      const maxH = Math.max(120, window.innerHeight - 120);
      const p = posRef.current;

      p.x += p.vx;
      p.y += p.vy;

      if (p.x <= 16) {
        p.x = 16;
        p.vx = Math.abs(p.vx);
      } else if (p.x >= maxW) {
        p.x = maxW;
        p.vx = -Math.abs(p.vx);
      }

      if (p.y <= 76) {
        p.y = 76;
        p.vy = Math.abs(p.vy);
      } else if (p.y >= maxH) {
        p.y = maxH;
        p.vy = -Math.abs(p.vy);
      }

      setPos({ x: Math.round(p.x), y: Math.round(p.y) });
      frameId = requestAnimationFrame(step);
    };

    frameId = requestAnimationFrame(step);
    return () => cancelAnimationFrame(frameId);
  }, [hidden, roaming, hovered]);

  if (hidden) {
    return (
      <button
        onClick={() => setHidden(false)}
        className="fixed bottom-5 right-5 z-50 flex items-center gap-2 px-3.5 py-2 rounded-full bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold shadow-lg transition"
      >
        <MessageCircle className="w-4 h-4" />
        Wake Pip
      </button>
    );
  }

  const pageContent = PAGE_TIPS[currentPage];
  const currentTip = pageContent.tips[tipIndex % pageContent.tips.length];
  const renderX = roaming ? pos.x : undefined;
  const renderY = roaming ? pos.y : undefined;
  const bubbleBelow = (renderY ?? 400) < 230;
  const bubbleLeft = typeof window !== 'undefined' && (renderX ?? 0) > window.innerWidth - 320;

  return (
    <div
      style={
        roaming
          ? { left: `${pos.x}px`, top: `${pos.y}px` }
          : { right: '24px', bottom: '24px' }
      }
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
      className="fixed z-50 select-none"
    >
      {/* Speech Bubble */}
      {bubbleOpen && (
        <div
          className={`absolute w-72 rounded-2xl bg-white border border-emerald-200 shadow-xl p-3.5 text-slate-800 ${
            bubbleBelow ? 'top-20' : 'bottom-20'
          } ${bubbleLeft ? 'right-0' : 'left-0'}`}
        >
          <div className="flex items-center justify-between gap-2 mb-1.5">
            <span className="inline-flex items-center gap-1 text-xs font-bold text-emerald-700">
              <Sparkles className="w-3.5 h-3.5" />
              Pip • Guide
            </span>
            <div className="flex items-center gap-1">
              <button
                onClick={() => setRoaming((r) => !r)}
                title={roaming ? 'Rest in corner' : 'Let Pip bounce'}
                className="p-1 rounded-lg hover:bg-slate-100 text-slate-500"
              >
                {roaming ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
              </button>
              <button
                onClick={() => setHidden(true)}
                title="Hide Pip"
                className="p-1 rounded-lg hover:bg-slate-100 text-slate-500"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>

          <p className="text-[11px] font-semibold text-emerald-800 mb-1">
            {pageContent.greeting}
          </p>
          <p className="text-xs text-slate-600 leading-relaxed">{currentTip}</p>

          <div className="mt-2.5 pt-2 border-t border-slate-100 flex items-center justify-between">
            <span className="text-[11px] text-slate-400">
              Tip {(tipIndex % pageContent.tips.length) + 1}/{pageContent.tips.length}
            </span>
            <button
              onClick={() => setTipIndex((i) => i + 1)}
              className="inline-flex items-center gap-1 text-xs font-semibold text-emerald-700 hover:text-emerald-600"
            >
              Next tip
              <ChevronRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      )}

      {/* Cute Bouncing Creature Button */}
      <button
        onClick={() => setBubbleOpen((o) => !o)}
        title="Click Pip to toggle help"
        className="animate-pip-bob group relative w-16 h-16 rounded-full flex items-center justify-center focus:outline-none"
      >
        <svg viewBox="0 0 80 80" className="w-16 h-16 drop-shadow-md">
          {/* Little sprout/antenna */}
          <path
            d="M40 16 C40 8, 48 6, 51 11 C47 14, 43 15, 40 16 Z"
            fill="#34D399"
            stroke="#065F46"
            strokeWidth="2"
          />
          {/* Body */}
          <rect
            x="14"
            y="18"
            width="52"
            height="48"
            rx="24"
            fill="#10B981"
            stroke="#064E3B"
            strokeWidth="2.5"
          />
          {/* Soft belly highlight */}
          <ellipse cx="40" cy="48" rx="16" ry="12" fill="#A7F3D0" opacity="0.65" />
          {/* Eyes */}
          <circle cx="30" cy="37" r="4.2" fill="#064E3B" />
          <circle cx="50" cy="37" r="4.2" fill="#064E3B" />
          <circle cx="31.5" cy="35.5" r="1.4" fill="#FFFFFF" />
          <circle cx="51.5" cy="35.5" r="1.4" fill="#FFFFFF" />
          {/* Rosy cheeks */}
          <ellipse cx="23" cy="43" rx="3.5" ry="2" fill="#FDA4AF" opacity="0.85" />
          <ellipse cx="57" cy="43" rx="3.5" ry="2" fill="#FDA4AF" opacity="0.85" />
          {/* Happy smile */}
          <path
            d="M34 44 Q40 50 46 44"
            fill="none"
            stroke="#064E3B"
            strokeWidth="2.5"
            strokeLinecap="round"
          />
        </svg>
      </button>
    </div>
  );
};
