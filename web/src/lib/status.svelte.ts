import type { StatusData } from './types';
import { apiFetch, session } from './session.svelte';

class StatusStore {
  data = $state<StatusData | null>(null);
  connected = $state(false);
  lastUpdate = $state(0);
  paused = $state(false);
  error = $state<string | null>(null);
  private source: EventSource | null = null;
  private pollTimer: number | null = null;
  private reconnectTimer: number | null = null;
  private started = false;

  start() {
    if (this.started) return;
    this.started = true;
    this.pollTimer = window.setInterval(() => {
      if (this.paused || this.connected) return;
      if (!this.eligible()) return;
      void this.refresh();
    }, 3000);
  }

  stop() {
    this.started = false;
    if (this.pollTimer !== null) {
      window.clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
    this.disconnect();
  }

  private eligible(): boolean {
    return session.ready && (session.authenticated || !session.authRequired);
  }

  connect() {
    this.start();
    if (!this.eligible()) return;
    this.disconnect(true);
    try {
      const source = new EventSource('/api/v1/stream');
      this.source = source;
      source.onopen = () => {
        this.connected = true;
        this.error = null;
      };
      source.addEventListener('status', (event) => {
        if (this.paused) return;
        try {
          const data = JSON.parse((event as MessageEvent).data) as StatusData;
          this.apply(data);
          this.connected = true;
        } catch {
          // ignore malformed frames; polling fallback will retry
        }
      });
      source.onerror = () => {
        this.connected = false;
        if (source.readyState === EventSource.CLOSED) {
          this.source = null;
          this.scheduleReconnect();
        }
      };
    } catch {
      this.connected = false;
      this.scheduleReconnect();
    }
  }

  private scheduleReconnect() {
    if (this.reconnectTimer !== null) return;
    this.reconnectTimer = window.setTimeout(() => {
      this.reconnectTimer = null;
      if (this.eligible()) this.connect();
    }, 3500);
  }

  disconnect(keepStarted = false) {
    if (this.source) {
      this.source.close();
      this.source = null;
    }
    this.connected = false;
    if (!keepStarted) {
      // keep the fallback timer managed by start/stop
    }
  }

  async refresh() {
    if (!this.eligible()) return;
    try {
      const data = await apiFetch<StatusData>('/api/v1/overview', { quiet: true });
      if (!this.paused) this.apply(data);
      this.error = null;
    } catch (err) {
      this.error = err instanceof Error ? err.message : 'status unavailable';
    }
  }

  apply(data: StatusData) {
    this.data = data;
    this.lastUpdate = Date.now();
    // HTTP fallback polling updates freshness but must not masquerade as an
    // open SSE stream; otherwise the poll timer would stop forever.
  }

  togglePause() {
    this.paused = !this.paused;
    if (!this.paused) {
      void this.refresh();
    }
  }
}

export const status = new StatusStore();
