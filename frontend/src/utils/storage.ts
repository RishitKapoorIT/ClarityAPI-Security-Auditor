import type { ScanResponse, StoredScanRecord, UserAccount } from '../types';

const USERS_KEY = 'clarity_users_v2';
const SESSION_KEY = 'clarity_session_user_v2';
const SCANS_KEY = 'clarity_scan_history_v2';

const SEED_USERS: UserAccount[] = [
  {
    username: 'alice_sec',
    password: 'alice123',
    displayName: 'Alice (AppSec)',
    role: 'user',
    createdAt: '2026-11-28T10:00:00Z',
    lastLoginAt: '2026-11-28T10:00:00Z',
  },
  {
    username: 'bob_dev',
    password: 'bob123',
    displayName: 'Bob (Backend Dev)',
    role: 'user',
    createdAt: '2026-11-28T10:05:00Z',
    lastLoginAt: '2026-11-28T10:05:00Z',
  },
  {
    username: 'admin',
    password: 'admin123',
    displayName: 'Rishit (Admin)',
    role: 'admin',
    createdAt: '2026-11-28T09:00:00Z',
    lastLoginAt: '2026-11-28T09:00:00Z',
  },
];

export function getUsers(): UserAccount[] {
  try {
    const raw = localStorage.getItem(USERS_KEY);
    if (!raw) {
      localStorage.setItem(USERS_KEY, JSON.stringify(SEED_USERS));
      return SEED_USERS;
    }
    return JSON.parse(raw) as UserAccount[];
  } catch {
    return SEED_USERS;
  }
}

function saveUsers(users: UserAccount[]): void {
  localStorage.setItem(USERS_KEY, JSON.stringify(users));
}

export function authenticateUser(username: string, password: string): UserAccount | null {
  const users = getUsers();
  const idx = users.findIndex(
    (u) => u.username.toLowerCase() === username.trim().toLowerCase() && u.password === password
  );
  if (idx === -1) return null;
  const updated: UserAccount = { ...users[idx], lastLoginAt: new Date().toISOString() };
  users[idx] = updated;
  saveUsers(users);
  localStorage.setItem(SESSION_KEY, updated.username);
  return updated;
}

export function registerUser(
  username: string,
  password: string,
  displayName: string
): { user?: UserAccount; error?: string } {
  const cleanUser = username.trim().toLowerCase();
  if (!cleanUser || cleanUser.length < 3) {
    return { error: 'Username must be at least 3 characters.' };
  }
  if (password.length < 6) {
    return { error: 'Password must be at least 6 characters.' };
  }
  const users = getUsers();
  if (users.some((u) => u.username.toLowerCase() === cleanUser)) {
    return { error: 'That username is already taken.' };
  }
  const now = new Date().toISOString();
  const newUser: UserAccount = {
    username: cleanUser,
    password,
    displayName: displayName.trim() || cleanUser,
    role: 'user',
    createdAt: now,
    lastLoginAt: now,
  };
  users.push(newUser);
  saveUsers(users);
  localStorage.setItem(SESSION_KEY, newUser.username);
  return { user: newUser };
}

export function getCurrentSessionUser(): UserAccount | null {
  try {
    const uname = localStorage.getItem(SESSION_KEY);
    if (!uname) return null;
    return getUsers().find((u) => u.username === uname) ?? null;
  } catch {
    return null;
  }
}

export function clearSessionUser(): void {
  localStorage.removeItem(SESSION_KEY);
}

export function getAllScanRecords(): StoredScanRecord[] {
  try {
    const raw = localStorage.getItem(SCANS_KEY);
    return raw ? (JSON.parse(raw) as StoredScanRecord[]) : [];
  } catch {
    return [];
  }
}

export function getUserScanRecords(username: string): StoredScanRecord[] {
  return getAllScanRecords().filter((r) => r.username === username);
}

export function saveScanRecord(username: string, scan: ScanResponse): void {
  const all = getAllScanRecords();
  const record: StoredScanRecord = {
    id: scan.scan_id,
    username,
    savedAt: new Date().toISOString(),
    scan,
  };
  const updated = [record, ...all].slice(0, 100);
  localStorage.setItem(SCANS_KEY, JSON.stringify(updated));
}

export function deleteScanRecord(scanId: string): void {
  const updated = getAllScanRecords().filter((r) => r.id !== scanId);
  localStorage.setItem(SCANS_KEY, JSON.stringify(updated));
}
