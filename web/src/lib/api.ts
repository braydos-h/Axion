export class ApiError extends Error {
  status: number;
  code: string;
  details?: unknown;

  constructor(status: number, message: string, code = 'error', details?: unknown) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

let unauthorizedHandler: (() => void) | null = null;

export function setUnauthorizedHandler(handler: () => void) {
  unauthorizedHandler = handler;
}

export interface RequestOptions extends RequestInit {
  csrf?: string | null;
  quiet?: boolean;
}

export async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const { csrf, quiet, ...init } = options;
  const headers = new Headers(init.headers);
  headers.set('Accept', 'application/json');
  if (csrf) headers.set('X-Axion-CSRF', csrf);
  if (init.body && !(init.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  let response: Response;
  try {
    response = await fetch(path, {
      ...init,
      headers,
      credentials: 'same-origin',
      cache: 'no-store',
    });
  } catch (err) {
    throw new ApiError(0, err instanceof Error ? err.message : 'network request failed', 'network');
  }
  if (response.status === 401 && path !== '/api/v1/session') {
    unauthorizedHandler?.();
  }
  if (!response.ok) {
    let message = `HTTP ${response.status}`;
    let code = 'error';
    let details: unknown;
    try {
      const body = await response.json();
      if (body && typeof body === 'object') {
        if (typeof body.error === 'string') message = body.error;
        if (typeof body.code === 'string') code = body.code;
        if (body.details !== undefined) details = body.details;
      }
    } catch {
      // keep status-derived message
    }
    if (!quiet) {
      // Callers decide how to display errors; this keeps the error useful in logs.
    }
    throw new ApiError(response.status, message, code, details);
  }
  if (response.status === 204) return undefined as T;
  const contentType = response.headers.get('content-type') ?? '';
  if (contentType.includes('application/json')) {
    return (await response.json()) as T;
  }
  return (await response.text()) as T;
}

export async function downloadFile(
  path: string,
  filename: string,
): Promise<{ headers: Headers }> {
  const response = await fetch(path, { credentials: 'same-origin', cache: 'no-store' });
  if (response.status === 401 && path !== '/api/v1/session') {
    unauthorizedHandler?.();
  }
  if (!response.ok) {
    let message = `Download failed (HTTP ${response.status})`;
    try {
      const body = await response.json();
      if (body?.error) message = body.error;
    } catch {
      // ignore
    }
    throw new ApiError(response.status, message);
  }
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 30_000);
  return { headers: response.headers };
}
