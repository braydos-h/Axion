import { ApiError, request, setUnauthorizedHandler, type RequestOptions } from './api';

interface SessionInfo {
  authenticated: boolean;
  auth_required: boolean;
  read_only: boolean;
  actor: string;
  csrf_token: string | null;
  auth_method: string;
  demo_only: boolean;
  demo_enabled: boolean;
  setup_required: boolean;
  version: string;
}

class SessionState {
  ready = $state(false);
  authenticated = $state(false);
  authRequired = $state(true);
  readOnly = $state(true);
  actor = $state('anonymous');
  csrf = $state<string | null>(null);
  authMethod = $state('none');
  demoOnly = $state(false);
  demoEnabled = $state(false);
  setupRequired = $state(false);
  version = $state('');
  error = $state<string | null>(null);
  loginError = $state<string | null>(null);
  loggingIn = $state(false);

  get canManage(): boolean {
    return this.authenticated;
  }

  async init() {
    try {
      const info = await request<SessionInfo>('/api/v1/session', { quiet: true });
      this.apply(info);
      this.error = null;
    } catch (err) {
      this.error = err instanceof Error ? err.message : 'Unable to reach the Axion API';
    } finally {
      this.ready = true;
    }
  }

  private apply(info: SessionInfo) {
    this.authenticated = info.authenticated;
    this.authRequired = info.auth_required;
    this.readOnly = info.read_only;
    this.actor = info.actor;
    this.csrf = info.csrf_token;
    this.authMethod = info.auth_method;
    this.demoOnly = info.demo_only;
    this.demoEnabled = info.demo_enabled;
    this.setupRequired = info.setup_required;
    this.version = info.version;
  }

  async login(token: string): Promise<boolean> {
    if (!token.trim()) {
      this.loginError = 'Enter the management token.';
      return false;
    }
    this.loggingIn = true;
    this.loginError = null;
    try {
      const result = await request<{ authenticated: boolean; csrf_token: string; version: string }>(
        '/api/v1/session',
        { method: 'POST', body: JSON.stringify({ token }) },
      );
      this.authenticated = true;
      this.authRequired = true;
      this.readOnly = false;
      this.actor = 'session';
      this.csrf = result.csrf_token;
      this.authMethod = 'session';
      this.version = result.version;
      return true;
    } catch (err) {
      this.loginError =
        err instanceof ApiError
          ? err.status === 429
            ? 'Too many failed attempts. Wait a minute and try again.'
            : err.message
          : 'Login failed';
      return false;
    } finally {
      this.loggingIn = false;
    }
  }

  async logout() {
    try {
      await request('/api/v1/session', { method: 'DELETE' });
    } catch {
      // session is cleared locally regardless
    }
    this.authenticated = false;
    this.csrf = null;
    this.actor = 'anonymous';
    this.authMethod = 'none';
    this.readOnly = true;
  }

  expire() {
    this.authenticated = false;
    this.csrf = null;
    this.actor = 'anonymous';
    this.authMethod = 'none';
  }
}

export const session = new SessionState();
setUnauthorizedHandler(() => session.expire());

export function apiFetch<T>(path: string, options: RequestOptions = {}): Promise<T> {
  return request<T>(path, { ...options, csrf: session.csrf ?? undefined });
}

class ThemeState {
  current = $state<'dark' | 'light'>('dark');

  init() {
    let stored: string | null = null;
    try {
      stored = localStorage.getItem('axion.theme');
    } catch {
      stored = null;
    }
    if (stored === 'light' || stored === 'dark') {
      this.current = stored;
    } else if (typeof window !== 'undefined' && window.matchMedia?.('(prefers-color-scheme: light)').matches) {
      this.current = 'light';
    }
    this.apply();
  }

  toggle() {
    this.current = this.current === 'dark' ? 'light' : 'dark';
    try {
      localStorage.setItem('axion.theme', this.current);
    } catch {
      // storage is optional
    }
    this.apply();
  }

  private apply() {
    if (typeof document !== 'undefined') {
      document.documentElement.dataset.theme = this.current;
    }
  }
}

export const theme = new ThemeState();
