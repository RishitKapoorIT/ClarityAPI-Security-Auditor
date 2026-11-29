import React, { useEffect, useRef, useState } from 'react';
import { MessageCircle, Sparkles, X, Pause, Play, ChevronRight, Send } from 'lucide-react';
import type { AppPage } from '../types';

interface HelperMascotProps {
  currentPage: AppPage;
}

const PAGE_NOTES: Record<AppPage, { title: string; greeting: string; tips: string[] }> = {
  login: {
    title: 'L.U.M.I. • Welcome',
    greeting: "Hi there! I'm L.U.M.I. (Log, URL & Mitigation Inspector)!",
    tips: [
      'Please sign in or create an account on the right to unlock the full API & Log Security tools!',
      'Just browsing? Click one of the Demo Account badges below the form to jump straight in.',
      'Once you log in, I will follow you to every tab and explain what each security check does!',
    ],
  },
  scan: {
    title: 'L.U.M.I. • API Scanner',
    greeting: "You're in the API Scanner! Let's check an endpoint safely.",
    tips: [
      'Click "Load Demo Target" to test our built-in /api/demo endpoints right away—works live on Vercel too!',
      'You can upload a .json or .yaml OpenAPI file or paste it directly to discover routes.',
      'Add User A and User B tokens so I can test for BOLA/IDOR cross-user access.',
    ],
  },
  jwt: {
    title: 'L.U.M.I. • JWT Inspector',
    greeting: 'Inspecting JSON Web Tokens!',
    tips: [
      'Paste any JWT to decode its Header and Payload and spot weak dev secrets or missing expiry.',
      'Add an optional Target URL to test whether the server rejects alg:none or tampered signatures.',
    ],
  },
  logs: {
    title: 'L.U.M.I. • Log Triage & IR',
    greeting: 'Welcome to API Log Triage & Incident Response!',
    tips: [
      'Click "Load Sample Attack Log" to see how I detect BOLA enumeration, brute-force spikes, and traversal probes.',
      'Every detected incident includes its MITRE ATT&CK ID and a 3-step IR containment playbook!',
    ],
  },
  results: {
    title: 'L.U.M.I. • Audit Report',
    greeting: 'Here is your Security Report & MITRE Coverage!',
    tips: [
      'Check the MITRE ATT&CK & OWASP tags on each finding to understand the attacker technique.',
      'Expand any IR Playbook to see immediate containment, eradication, and verification steps.',
      'Export your report as Markdown or JSON anytime—it is also auto-saved in your Profile!',
    ],
  },
  profile: {
    title: 'L.U.M.I. • Your Profile',
    greeting: 'Your personal audit history lives here!',
    tips: [
      'Every scan you run is saved here so you can reopen or compare past security scores anytime.',
    ],
  },
  admin: {
    title: 'L.U.M.I. • Admin Telemetry',
    greeting: 'Admin view: monitor workspace activity & findings!',
    tips: [
      'See all registered/logged-in users, how many sites each person audited, and top vulnerability categories.',
    ],
  },
};

function answerLocalQuestion(question: string, page: AppPage): string {
  const q = question.toLowerCase();
  if (q.includes('bola') || q.includes('idor')) {
    return 'BOLA/IDOR happens when User B can read User A’s object ID (like /users/1). Always verify resource.owner_id == current_user.sub!';
  }
  if (q.includes('jwt') || q.includes('token') || q.includes('alg')) {
    return 'JWTs should always enforce a strong secret/key, reject alg:none, and include short-lived exp, iss, and aud claims.';
  }
  if (q.includes('mitre') || q.includes('log') || q.includes('ir')) {
    return 'MITRE ATT&CK maps findings to real adversary techniques (like T1087 Discovery or T1110 Brute Force) paired with IR containment steps.';
  }
  if (q.includes('demo') || q.includes('test')) {
    return 'Click "Load Demo Target" on New Scan or "Load Sample Attack Log" on Log Triage to test everything safely in one click!';
  }
  return `Great question! On this "${page}" page, ${PAGE_NOTES[page].tips[0]} (Full AI chat hookup coming soon!)`;
}

export const HelperMascot: React.FC<HelperMascotProps> = ({ currentPage }) => {
  const [hidden, setHidden] = useState(false);
  const [roaming, setRoaming] = useState(true);
  const [bubbleOpen, setBubbleOpen] = useState(true);
  const [tipIndex, setTipIndex] = useState(0);
  const [hovered, setHovered] = useState(false);
  const [chatInput, setChatInput] = useState('');
  const [chatReply, setChatReply] = useState<string | null>(null);

  const posRef = useRef({ x: 32, y: 120, vx: 1.15, vy: 0.85 });
  const [pos, setPos] = useState({ x: 32, y: 120 });

  useEffect(() => {
    setTipIndex(0);
    setChatReply(null);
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
      const maxW = Math.max(120, window.innerWidth - 100);
      const maxH = Math.max(120, window.innerHeight - 100);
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
        Wake L.U.M.I.
      </button>
    );
  }

  const pageContent = PAGE_NOTES[currentPage];
  const currentTip = pageContent.tips[tipIndex % pageContent.tips.length];

  // Viewport-safe bubble anchoring: when docked (paused), always anchor right-0 bottom-20!
  const bubbleBelow = roaming && pos.y < 270;
  const bubbleAlignRight = !roaming || (typeof window !== 'undefined' && pos.x > window.innerWidth - 330);

  const handleAsk = (e: React.FormEvent) => {
    e.preventDefault();
    if (!chatInput.trim()) return;
    setChatReply(answerLocalQuestion(chatInput.trim(), currentPage));
    setChatInput('');
  };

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
      {bubbleOpen && (
        <div
          className={`absolute w-72 max-w-[calc(100vw-2rem)] rounded-2xl bg-white border border-emerald-200 shadow-xl p-3.5 text-slate-800 ${
            bubbleBelow ? 'top-20' : 'bottom-20'
          } ${bubbleAlignRight ? 'right-0' : 'left-0'}`}
        >
          <div className="flex items-center justify-between gap-2 mb-1.5">
            <span className="inline-flex items-center gap-1 text-xs font-bold text-emerald-700 truncate">
              <Sparkles className="w-3.5 h-3.5 shrink-0" />
              {pageContent.title}
            </span>
            <div className="flex items-center gap-1 shrink-0">
              <button
                onClick={() => setRoaming((r) => !r)}
                title={roaming ? 'Pause in corner' : 'Let L.U.M.I. bounce'}
                className="p-1 rounded-lg hover:bg-slate-100 text-slate-500"
              >
                {roaming ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
              </button>
              <button
                onClick={() => setHidden(true)}
                title="Hide L.U.M.I."
                className="p-1 rounded-lg hover:bg-slate-100 text-slate-500"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>

          <p className="text-[11px] font-semibold text-emerald-800 mb-1">
            {pageContent.greeting}
          </p>
          <p className="text-xs text-slate-600 leading-relaxed">
            {chatReply ?? currentTip}
          </p>

          <form onSubmit={handleAsk} className="mt-2.5 flex items-center gap-1.5">
            <input
              type="text"
              value={chatInput}
              onChange={(e) => setChatInput(e.target.value)}
              placeholder="Ask L.U.M.I. (AI chat ready)..."
              className="flex-1 min-w-0 px-2.5 py-1.5 rounded-lg border border-slate-200 bg-slate-50 text-xs text-slate-800 focus:outline-none focus:ring-1 focus:ring-emerald-500"
            />
            <button
              type="submit"
              title="Send"
              className="p-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white"
            >
              <Send className="w-3 h-3" />
            </button>
          </form>

          <div className="mt-2 pt-2 border-t border-slate-100 flex items-center justify-between">
            <span className="text-[11px] text-slate-400">
              Tip {(tipIndex % pageContent.tips.length) + 1}/{pageContent.tips.length}
            </span>
            <button
              onClick={() => {
                setChatReply(null);
                setTipIndex((i) => i + 1);
              }}
              className="inline-flex items-center gap-1 text-xs font-semibold text-emerald-700 hover:text-emerald-600"
            >
              Next tip
              <ChevronRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      )}

      {/* Cute Animated L.U.M.I. Sprite */}
      <button
        onClick={() => setBubbleOpen((o) => !o)}
        title="L.U.M.I. — Log, URL & Mitigation Inspector"
        className="animate-lumi-bob hover:scale-110 transition-transform relative w-16 h-16 rounded-full flex items-center justify-center focus:outline-none"
      >
        <svg viewBox="0 0 80 80" className="w-16 h-16 drop-shadow-md overflow-visible">
          {/* Wiggling sprout antenna */}
          <g className="animate-lumi-wiggle">
            <path
              d="M40 17 C40 8, 49 5, 53 11 C48 15, 44 16, 40 17 Z"
              fill="#34D399"
              stroke="#065F46"
              strokeWidth="2"
            />
          </g>
          {/* Cute side ears */}
          <circle cx="13" cy="36" r="6" fill="#059669" stroke="#064E3B" strokeWidth="2" />
          <circle cx="67" cy="36" r="6" fill="#059669" stroke="#064E3B" strokeWidth="2" />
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
          {/* Soft belly */}
          <ellipse cx="40" cy="49" rx="16" ry="12" fill="#A7F3D0" opacity="0.7" />
          {/* Blinking eyes */}
          <g className="animate-lumi-blink">
            <circle cx="30" cy="37" r="4.3" fill="#064E3B" />
            <circle cx="50" cy="37" r="4.3" fill="#064E3B" />
            <circle cx="31.5" cy="35.3" r="1.4" fill="#FFFFFF" />
            <circle cx="51.5" cy="35.3" r="1.4" fill="#FFFFFF" />
          </g>
          {/* Rosy cheeks */}
          <ellipse cx="22.5" cy="43" rx="3.5" ry="2" fill="#FDA4AF" opacity="0.85" />
          <ellipse cx="57.5" cy="43" rx="3.5" ry="2" fill="#FDA4AF" opacity="0.85" />
          {/* Smile */}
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
