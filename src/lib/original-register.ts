import {
  approveEmailAccess,
  fetchAccessLists,
  fetchBackupStatus,
  lockBackupSession,
  revokeEmailAccess,
  setupBackupPinServer,
  verifyBackupPinServer,
  type AccessListsResponse,
} from '@/src/lib/auth';

export type OriginalSession = {
  id: string;
  data: string;
  coach: string;
  cat: string;
  loc: string;
  locx: string;
  tipo: string[];
  det: Record<string, unknown>;
  presenti: string[];
  planIds?: string[];
  cond: string;
  note: string;
};

const LOCAL_SESSIONS_KEY = 'lt_local_sessions_v1';
const ALLOWED_CATEGORIES = new Set(['Junior', 'Team', 'Rebel']);

function readLocalSessions(): OriginalSession[] {
  try {
    const raw = localStorage.getItem(LOCAL_SESSIONS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    const valid = parsed.filter(
      (s): s is OriginalSession =>
        Boolean(s && typeof s.cat === 'string' && ALLOWED_CATEGORIES.has(s.cat)),
    );
    if (valid.length !== parsed.length) {
      writeLocalSessions(valid);
    }
    return valid;
  } catch {
    return [];
  }
}

function writeLocalSessions(sessions: OriginalSession[]): void {
  try {
    localStorage.setItem(LOCAL_SESSIONS_KEY, JSON.stringify(sessions));
  } catch {
    // Ignore storage quota errors
  }
}

export const originalRegister = {
  async list(): Promise<OriginalSession[]> {
    return readLocalSessions().sort((a, b) => (b.data || '').localeCompare(a.data || ''));
  },

  async add(session: OriginalSession): Promise<OriginalSession> {
    const saved: OriginalSession = {
      ...session,
      id:
        session.id ||
        (typeof crypto !== 'undefined' && crypto.randomUUID
          ? crypto.randomUUID()
          : String(Date.now())),
      coach: session.coach.trim(),
    };
    const existing = readLocalSessions().filter((s) => s.id !== saved.id);
    writeLocalSessions([saved, ...existing]);
    return saved;
  },

  async remove(id: string): Promise<void> {
    const remaining = readLocalSessions().filter((s) => s.id !== id);
    writeLocalSessions(remaining);
  },

  async backupStatus(): Promise<{ configured: boolean }> {
    return fetchBackupStatus();
  },

  async setupBackupPin(pin: string): Promise<{ ok: boolean; error?: string }> {
    return setupBackupPinServer(pin);
  },

  async verifyBackupPin(pin: string): Promise<{ ok: boolean; error?: string }> {
    return verifyBackupPinServer(pin);
  },

  async lockBackup(): Promise<void> {
    return lockBackupSession();
  },

  async listAccess(): Promise<AccessListsResponse> {
    return fetchAccessLists();
  },

  async approveAccess(email: string): Promise<AccessListsResponse> {
    return approveEmailAccess(email);
  },

  async revokeAccess(email: string): Promise<AccessListsResponse> {
    return revokeEmailAccess(email);
  },
};
