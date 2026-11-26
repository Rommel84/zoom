export type AccessListsResponse = {
  approved: string[];
  segreteriaEmail?: string;
};

// Short-lived Bearer token held strictly in memory (never in localStorage/sessionStorage).
let memoryToken: string | null = null;

function apiHeaders(includeJson = false): HeadersInit {
  const headers: Record<string, string> = {
    'X-Requested-With': 'XMLHttpRequest',
  };
  if (includeJson) {
    headers['Content-Type'] = 'application/json';
  }
  if (memoryToken) {
    headers['Authorization'] = `Bearer ${memoryToken}`;
  }
  return headers;
}

export async function fetchBackupStatus(): Promise<{ configured: boolean }> {
  const res = await fetch('/api/backup/status', {
    method: 'GET',
    headers: apiHeaders(false),
  });
  if (!res.ok) {
    return { configured: true };
  }
  return (await res.json()) as { configured: boolean };
}

export async function setupBackupPinServer(
  pin: string,
): Promise<{ ok: boolean; error?: string }> {
  const res = await fetch('/api/backup/setup-pin', {
    method: 'POST',
    headers: apiHeaders(true),
    body: JSON.stringify({ pin }),
  });
  const data = (await res.json().catch(() => ({}))) as {
    ok?: boolean;
    token?: string;
    error?: string;
  };
  if (!res.ok || !data.ok || !data.token) {
    return { ok: false, error: data.error || 'Impossibile impostare il codice segreto.' };
  }
  memoryToken = data.token;
  return { ok: true };
}

export async function verifyBackupPinServer(
  pin: string,
): Promise<{ ok: boolean; error?: string }> {
  const res = await fetch('/api/backup/verify-pin', {
    method: 'POST',
    headers: apiHeaders(true),
    body: JSON.stringify({ pin }),
  });
  const data = (await res.json().catch(() => ({}))) as {
    ok?: boolean;
    token?: string;
    error?: string;
  };
  if (!res.ok || !data.ok || !data.token) {
    return { ok: false, error: data.error || 'Codice segreto non corretto.' };
  }
  memoryToken = data.token;
  return { ok: true };
}

export async function lockBackupSession(): Promise<void> {
  const hadToken = Boolean(memoryToken);
  if (hadToken) {
    await fetch('/api/backup/lock', {
      method: 'POST',
      headers: apiHeaders(false),
    }).catch(() => {});
  }
  memoryToken = null;
}

export async function fetchAccessLists(): Promise<AccessListsResponse> {
  const res = await fetch('/api/admin/access', {
    method: 'GET',
    headers: apiHeaders(false),
  });
  if (!res.ok) {
    const data = (await res.json().catch(() => ({}))) as { error?: string };
    throw new Error(data.error || 'Impossibile caricare gli accessi.');
  }
  return (await res.json()) as AccessListsResponse;
}

export async function approveEmailAccess(email: string): Promise<AccessListsResponse> {
  const res = await fetch('/api/admin/access/approve', {
    method: 'POST',
    headers: apiHeaders(true),
    body: JSON.stringify({ email }),
  });
  const data = (await res.json().catch(() => ({}))) as {
    approved?: string[];
    segreteriaEmail?: string;
    error?: string;
  };
  if (!res.ok) {
    throw new Error(data.error || 'Errore durante l’aggiunta.');
  }
  return { approved: data.approved || [], segreteriaEmail: data.segreteriaEmail };
}

export async function revokeEmailAccess(email: string): Promise<AccessListsResponse> {
  const res = await fetch('/api/admin/access/revoke', {
    method: 'POST',
    headers: apiHeaders(true),
    body: JSON.stringify({ email }),
  });
  const data = (await res.json().catch(() => ({}))) as {
    approved?: string[];
    segreteriaEmail?: string;
    error?: string;
  };
  if (!res.ok) {
    throw new Error(data.error || 'Errore durante la rimozione.');
  }
  return { approved: data.approved || [], segreteriaEmail: data.segreteriaEmail };
}
