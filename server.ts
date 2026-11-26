import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express, { type NextFunction, type Request, type Response } from 'express';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';

// Token signing key: uses env var when provided, otherwise ephemeral random key in memory.
const SESSION_SECRET =
  process.env.SESSION_SECRET && process.env.SESSION_SECRET.length >= 16
    ? process.env.SESSION_SECRET
    : crypto.randomBytes(32).toString('hex');

const BACKUP_TOKEN_TTL_SECONDS = 60 * 60; // 1 hour unlock window

type ScryptRecord = {
  salt: string;
  hash: string;
};

type BackupAuthedRequest = Request & {
  backupTokenId?: string;
};

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

function normalizeEmail(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const email = raw.trim().toLowerCase();
  if (!email || email.length > 254 || !EMAIL_REGEX.test(email)) return null;
  return email;
}

function hashSecret(secret: string): ScryptRecord {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(secret, salt, 64).toString('hex');
  return { salt, hash };
}

function verifyScrypt(candidate: string, record: ScryptRecord): boolean {
  const derived = crypto.scryptSync(candidate, record.salt, 64);
  const stored = Buffer.from(record.hash, 'hex');
  if (derived.length !== stored.length) return false;
  return crypto.timingSafeEqual(derived, stored);
}

function constantTimeCompare(candidate: string, expected: string): boolean {
  const a = crypto.createHash('sha256').update(candidate).digest();
  const b = crypto.createHash('sha256').update(expected).digest();
  return crypto.timingSafeEqual(a, b);
}

// Server-side in-memory store (zero plaintext credential files on disk)
const SEGRETERIA_EMAIL = 'info@liberi-tutti.eu';
let claimedBackupPinHash: ScryptRecord | null = null;
const approvedEmails = new Set<string>([SEGRETERIA_EMAIL]);
const revokedTokenIds = new Set<string>();

function isBackupPinConfigured(): boolean {
  return Boolean(process.env.BACKUP_PIN?.trim()) || Boolean(claimedBackupPinHash);
}

function verifyBackupPin(candidate: string): boolean {
  const envPin = process.env.BACKUP_PIN?.trim();
  if (envPin) {
    return constantTimeCompare(candidate, envPin);
  }
  if (claimedBackupPinHash) {
    return verifyScrypt(candidate, claimedBackupPinHash);
  }
  return false;
}

// Signed stateless Bearer token for unlocked Backup & Accessi area
function signBackupToken(): string {
  const now = Math.floor(Date.now() / 1000);
  const jti = crypto.randomBytes(16).toString('hex');
  const payload = Buffer.from(
    JSON.stringify({ scope: 'backup_admin', jti, iat: now, exp: now + BACKUP_TOKEN_TTL_SECONDS }),
    'utf8',
  ).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifyBackupToken(token: string): string | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payloadB64, sigB64] = parts;
  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payloadB64)
    .digest('base64url');

  const sigBuf = Buffer.from(sigB64);
  const expectedBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
    return null;
  }

  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as {
      scope?: unknown;
      jti?: unknown;
      exp?: unknown;
    };
    if (
      parsed.scope !== 'backup_admin' ||
      typeof parsed.jti !== 'string' ||
      typeof parsed.exp !== 'number'
    ) {
      return null;
    }
    const now = Math.floor(Date.now() / 1000);
    if (parsed.exp <= now || revokedTokenIds.has(parsed.jti)) {
      return null;
    }
    return parsed.jti;
  } catch {
    return null;
  }
}

function extractBearerToken(req: Request): string | null {
  const authHeader = req.get('authorization');
  if (authHeader && authHeader.startsWith('Bearer ')) {
    const bearer = authHeader.slice(7).trim();
    if (bearer) return bearer;
  }
  return null;
}

// Simple in-memory rate limiter for PIN endpoints
const rateLimitBuckets = new Map<string, number[]>();
const RATE_LIMIT_WINDOW_MS = 15 * 60 * 1000;
const RATE_LIMIT_MAX = 20;

function checkRateLimit(key: string): boolean {
  const now = Date.now();
  const timestamps = (rateLimitBuckets.get(key) || []).filter(
    (t) => now - t < RATE_LIMIT_WINDOW_MS,
  );
  if (timestamps.length >= RATE_LIMIT_MAX) {
    rateLimitBuckets.set(key, timestamps);
    return false;
  }
  timestamps.push(now);
  rateLimitBuckets.set(key, timestamps);
  return true;
}

function verifyCsrf(req: Request, res: Response, next: NextFunction): void {
  const requestedWith = req.get('x-requested-with');
  if (requestedWith !== 'XMLHttpRequest') {
    res.status(403).json({ error: 'Richiesta non autorizzata.' });
    return;
  }
  const origin = req.get('origin');
  if (origin) {
    try {
      const originHost = new URL(origin).host;
      const expectedHost = (req.get('x-forwarded-host') || req.get('host') || '')
        .split(',')[0]
        .trim();
      if (expectedHost && originHost !== expectedHost) {
        res.status(403).json({ error: 'Origine non consentita.' });
        return;
      }
    } catch {
      res.status(403).json({ error: 'Origine non valida.' });
      return;
    }
  }
  next();
}

function requireBackupAuth(req: BackupAuthedRequest, res: Response, next: NextFunction): void {
  const token = extractBearerToken(req);
  if (!token) {
    res.status(401).json({ error: 'Inserisci il codice segreto per accedere.' });
    return;
  }
  const jti = verifyBackupToken(token);
  if (!jti) {
    res.status(401).json({ error: 'Sessione Backup scaduta. Inserisci di nuovo il codice.' });
    return;
  }
  req.backupTokenId = jti;
  next();
}

async function startServer(): Promise<void> {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '16kb' }));

  // Check whether the Backup secret PIN is already configured
  app.get('/api/backup/status', (_req: Request, res: Response) => {
    res.json({ configured: isBackupPinConfigured() });
  });

  // One-time first-run Backup PIN setup (locks permanently once claimed or when BACKUP_PIN env is set)
  app.post('/api/backup/setup-pin', verifyCsrf, (req: Request, res: Response) => {
    const ip = req.ip || 'unknown';
    if (!checkRateLimit(`setup-pin:${ip}`)) {
      res.status(429).json({ ok: false, error: 'Troppi tentativi. Riprova tra qualche minuto.' });
      return;
    }
    if (isBackupPinConfigured()) {
      res.status(409).json({ ok: false, error: 'Il codice segreto è già configurato.' });
      return;
    }
    const body = req.body as Record<string, unknown> | null;
    const pin = typeof body?.pin === 'string' ? body.pin.trim() : '';
    if (pin.length < 4 || pin.length > 32) {
      res.status(400).json({ ok: false, error: 'Inserisci un codice di almeno 4 caratteri.' });
      return;
    }
    claimedBackupPinHash = hashSecret(pin);
    const token = signBackupToken();
    res.json({ ok: true, token });
  });

  // Verify Backup secret PIN (server-side only) and issue short-lived in-memory Bearer token
  app.post('/api/backup/verify-pin', verifyCsrf, (req: Request, res: Response) => {
    const ip = req.ip || 'unknown';
    if (!checkRateLimit(`pin:${ip}`)) {
      res.status(429).json({ ok: false, error: 'Troppi tentativi. Riprova tra qualche minuto.' });
      return;
    }
    if (!isBackupPinConfigured()) {
      res.status(503).json({ ok: false, error: 'Imposta prima il codice segreto.' });
      return;
    }
    const body = req.body as Record<string, unknown> | null;
    const pin = typeof body?.pin === 'string' ? body.pin.trim() : '';
    if (!pin || pin.length > 32) {
      res.status(400).json({ ok: false, error: 'Inserisci il codice segreto.' });
      return;
    }
    if (!verifyBackupPin(pin)) {
      res.status(401).json({ ok: false, error: 'Codice segreto non corretto.' });
      return;
    }
    const token = signBackupToken();
    res.json({ ok: true, token });
  });

  // Explicitly lock Backup & revoke the active Bearer token on the server
  app.post('/api/backup/lock', verifyCsrf, (req: Request, res: Response) => {
    const token = extractBearerToken(req);
    if (token) {
      const jti = verifyBackupToken(token);
      if (jti) {
        revokedTokenIds.add(jti);
      }
    }
    res.json({ ok: true });
  });

  // List authorized emails (protected by Backup PIN token)
  app.get('/api/admin/access', requireBackupAuth, (_req: BackupAuthedRequest, res: Response) => {
    res.json({
      approved: Array.from(approvedEmails).sort(),
      segreteriaEmail: SEGRETERIA_EMAIL,
    });
  });

  // Authorize an email (protected by Backup PIN token)
  app.post(
    '/api/admin/access/approve',
    verifyCsrf,
    requireBackupAuth,
    (req: BackupAuthedRequest, res: Response) => {
      const body = req.body as Record<string, unknown> | null;
      const email = normalizeEmail(body?.email);
      if (!email) {
        res.status(400).json({ error: 'Inserisci un indirizzo email valido.' });
        return;
      }
      approvedEmails.add(email);
      res.json({
        ok: true,
        approved: Array.from(approvedEmails).sort(),
        segreteriaEmail: SEGRETERIA_EMAIL,
      });
    },
  );

  // Revoke an authorized email (protected by Backup PIN token)
  app.post(
    '/api/admin/access/revoke',
    verifyCsrf,
    requireBackupAuth,
    (req: BackupAuthedRequest, res: Response) => {
      const body = req.body as Record<string, unknown> | null;
      const email = normalizeEmail(body?.email);
      if (!email) {
        res.status(400).json({ error: 'Indirizzo email non valido.' });
        return;
      }
      approvedEmails.delete(email);
      res.json({
        ok: true,
        approved: Array.from(approvedEmails).sort(),
        segreteriaEmail: SEGRETERIA_EMAIL,
      });
    },
  );

  if (!IS_PROD) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      const indexPath = path.join(distDir, 'index.html');
      if (fs.existsSync(indexPath)) {
        res.sendFile(indexPath);
      } else {
        res.status(404).send('Not found');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Registro Zoom server running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
