<script lang="ts">
  import { onMount } from 'svelte';
  import {
    BellRing,
    Check,
    CheckCheck,
    Plus,
    RefreshCw,
    Save,
    Send,
    Trash2,
    TriangleAlert,
  } from '@lucide/svelte';
  import { apiFetch, session } from '../lib/session.svelte';
  import { status } from '../lib/status.svelte';
  import { toasts } from '../lib/toasts.svelte';
  import EmptyState from '../lib/EmptyState.svelte';
  import type { AlertDelivery, AlertRecord, AlertRule } from '../lib/types';
  import {
    actionTone,
    formatDateTime,
    formatTime,
    percent,
    titleCase,
  } from '../lib/format';

  interface PublicAlertConfig {
    enabled: boolean;
    default_cooldown_seconds: number;
    webhook_configured: boolean;
    webhook_host: string | null;
    webhook_secret_configured: boolean;
    rules: AlertRule[];
  }
  interface AlertsPayload {
    config: PublicAlertConfig;
    alerts: AlertRecord[];
    deliveries: AlertDelivery[];
    stats: { unacknowledged: number; dropped_events: number };
  }
  interface EditableRule {
    id: string;
    name: string;
    enabled: boolean;
    actions: string;
    categories: string;
    protocols: string;
    rule_names: string;
    min_confidence: number;
    cooldown: string;
  }

  let payload = $state<AlertsPayload | null>(null);
  let enabled = $state(false);
  let defaultCooldown = $state(60);
  let webhookUrl = $state('');
  let webhookSecret = $state('');
  let clearWebhook = $state(false);
  let clearSecret = $state(false);
  let rules = $state<EditableRule[]>([]);
  let loading = $state(true);
  let saving = $state(false);
  let testing = $state(false);
  let error = $state<string | null>(null);
  let unackedOnly = $state(false);

  function parseCsv(value: string): string[] {
    return value.split(/[\n,]/).map((item) => item.trim()).filter(Boolean);
  }

  function editable(rule: AlertRule): EditableRule {
    return {
      id: rule.id,
      name: rule.name,
      enabled: rule.enabled,
      actions: rule.actions.join(', '),
      categories: rule.categories.join(', '),
      protocols: rule.protocols.join(', '),
      rule_names: rule.rule_names.join(', '),
      min_confidence: rule.min_confidence,
      cooldown: rule.cooldown_seconds === null ? '' : String(rule.cooldown_seconds),
    };
  }

  function apply(p: AlertsPayload) {
    payload = p;
    enabled = p.config.enabled;
    defaultCooldown = p.config.default_cooldown_seconds;
    rules = p.config.rules.map(editable);
    webhookUrl = '';
    webhookSecret = '';
    clearWebhook = false;
    clearSecret = false;
  }

  function formMatchesConfig(): boolean {
    if (!payload) return true;
    if (enabled !== payload.config.enabled) return false;
    if (Number(defaultCooldown) !== payload.config.default_cooldown_seconds) return false;
    if (rules.length !== payload.config.rules.length) return false;
    for (let index = 0; index < rules.length; index++) {
      if (JSON.stringify(rules[index]) !== JSON.stringify(editable(payload.config.rules[index]))) {
        return false;
      }
    }
    return (
      !webhookUrl.trim() &&
      !webhookSecret.trim() &&
      !clearWebhook &&
      !clearSecret
    );
  }

  const formDirty = $derived(!formMatchesConfig());

  async function load(silent = false, force = false) {
    if (!silent) loading = true;
    try {
      const data = await apiFetch<AlertsPayload>('/api/v1/alerts');
      // Background refreshes must not wipe edits being typed into the form.
      if (!formDirty || force) {
        apply(data);
      } else {
        payload = data;
      }
      error = null;
    } catch (err) {
      error = err instanceof Error ? err.message : 'Unable to load alerts';
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    void load();
    const timer = window.setInterval(() => {
      if (!status.paused) void load(true);
    }, 5000);
    return () => window.clearInterval(timer);
  });

  function addRule() {
    rules = [
      ...rules,
      {
        id: `rule-${crypto.randomUUID?.().slice(0, 8) ?? Math.random().toString(16).slice(2, 10)}`,
        name: 'New alert rule',
        enabled: true,
        actions: 'drop',
        categories: '',
        protocols: '',
        rule_names: '',
        min_confidence: 0.8,
        cooldown: '60',
      },
    ];
  }

  function removeRule(id: string) {
    rules = rules.filter((rule) => rule.id !== id);
  }

  async function save() {
    saving = true;
    try {
      const body: Record<string, unknown> = {
        enabled,
        default_cooldown_seconds: defaultCooldown,
        rules: rules.map((rule) => ({
          id: rule.id,
          name: rule.name,
          enabled: rule.enabled,
          actions: parseCsv(rule.actions).map((s) => s.toLowerCase()),
          categories: parseCsv(rule.categories).map((s) => s.toLowerCase()),
          protocols: parseCsv(rule.protocols).map((s) => s.toLowerCase()),
          rule_names: parseCsv(rule.rule_names),
          min_confidence: Number(rule.min_confidence),
          cooldown_seconds: rule.cooldown.trim() === '' ? null : Number(rule.cooldown),
        })),
        clear_webhook: clearWebhook,
        clear_secret: clearSecret,
      };
      if (webhookUrl.trim()) body.webhook_url = webhookUrl.trim();
      if (webhookSecret.trim()) body.webhook_secret = webhookSecret.trim();
      await apiFetch('/api/v1/alerts/config', { method: 'PUT', body: JSON.stringify(body) });
      toasts.ok('Alert configuration saved');
      await load(true, true);
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Could not save alert configuration');
    } finally {
      saving = false;
    }
  }

  async function sendTest() {
    testing = true;
    try {
      const result = await apiFetch<{ message: string }>('/api/v1/alerts/test', { method: 'POST' });
      toasts.ok(result.message);
      await load(true);
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Test failed');
    } finally {
      testing = false;
    }
  }

  async function acknowledge(id: number) {
    try {
      await apiFetch(`/api/v1/alerts/${id}/ack`, { method: 'POST' });
      await load(true);
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Acknowledge failed');
    }
  }

  async function acknowledgeAll() {
    try {
      const result = await apiFetch<{ acknowledged: number }>('/api/v1/alerts/ack-all', { method: 'POST' });
      toasts.ok(`Acknowledged ${result.acknowledged} alert(s)`);
      await load(true);
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Acknowledge failed');
    }
  }

  const visibleAlerts = $derived(
    (payload?.alerts ?? []).filter((alert) => !unackedOnly || !alert.acknowledged),
  );
  const canManage = $derived(session.canManage);
</script>

<div class="page-header">
  <div>
    <h2>Alerts</h2>
    <p>Route noteworthy detections to an in-app inbox and, only if you configure a destination, a signed webhook. No outbound network call happens otherwise.</p>
  </div>
  <div class="page-actions">
    <button class="btn" onclick={() => void load(false, true)}><RefreshCw size={14} /> Refresh</button>
    <button class="btn" onclick={() => void sendTest()} disabled={!canManage || testing}>
      {#if testing}<span class="spinner"></span>{:else}<Send size={14} />{/if} Send test
    </button>
  </div>
</div>

{#if error}
  <div class="notice danger" style="margin-bottom: 14px"><span class="grow">{error}</span><button class="btn small" onclick={() => void load(false, true)}>Retry</button></div>
{/if}
{#if !canManage}
  <div class="notice info" style="margin-bottom: 14px"><TriangleAlert size={15} /><span>Alerts are read-only in this session. Unlock management to edit destinations, rules or acknowledgements.</span></div>
{/if}

{#if loading && !payload}
  <div class="panel"><div class="panel-body"><div class="skeleton" style="height: 200px"></div></div></div>
{:else if payload}
  <div class="grid side-main">
    <section class="panel">
      <div class="panel-head">
        <div>
          <h3>Alert delivery</h3>
          <div class="sub">Rules are matched in the background; packet processing never waits for a webhook.</div>
        </div>
        <button class="btn primary small" onclick={() => void save()} disabled={!canManage || saving}>
          {#if saving}<span class="spinner"></span>{:else}<Save size={13} />{/if} Save configuration
        </button>
      </div>
      <div class="panel-body stack">
        <label class="checkbox">
          <input type="checkbox" bind:checked={enabled} disabled={!canManage} />
          Enable alert matching and the in-app inbox
        </label>
        <div class="form-grid">
          <div class="field">
            <label for="alerts-cooldown">Default cooldown (seconds)</label>
            <input id="alerts-cooldown" class="input" type="number" min="0" max="86400" bind:value={defaultCooldown} disabled={!canManage} />
            <span class="hint">Per rule and flow; prevents repeated alerts for the same flow.</span>
          </div>
          <div class="field">
            <span class="label">Webhook status</span>
            <div class="row" style="padding-top: 6px">
              {#if payload.config.webhook_configured}
                <span class="badge ok">configured · {payload.config.webhook_host}</span>
                {#if payload.config.webhook_secret_configured}<span class="badge">signed</span>{/if}
              {:else}
                <span class="badge">not configured</span>
              {/if}
            </div>
          </div>
          <div class="field">
            <label for="alerts-url">Webhook URL <span class="faint">(http/https)</span></label>
            <input id="alerts-url" class="input mono" bind:value={webhookUrl} placeholder={payload.config.webhook_configured ? 'Leave blank to keep current URL' : 'https://hooks.example/axion'} disabled={!canManage} />
          </div>
          <div class="field">
            <label for="alerts-secret">Signing secret <span class="faint">(optional, HMAC-SHA256)</span></label>
            <input id="alerts-secret" class="input mono" type="password" autocomplete="off" bind:value={webhookSecret} placeholder={payload.config.webhook_secret_configured ? 'Leave blank to keep current secret' : 'Optional shared secret'} disabled={!canManage} />
          </div>
        </div>
        <div class="row wrap">
          <label class="checkbox"><input type="checkbox" bind:checked={clearWebhook} disabled={!canManage} /> Clear webhook URL</label>
          <label class="checkbox"><input type="checkbox" bind:checked={clearSecret} disabled={!canManage} /> Clear signing secret</label>
        </div>
        <div class="notice info small">
          Webhooks are sent with <span class="code-inline">Content-Type: application/json</span>, do not follow redirects, and time out after 5 seconds. A configured secret adds <span class="code-inline">X-Axion-Signature: sha256=…</span> over the exact JSON body.
        </div>

        <div class="row between">
          <div class="section-title" style="margin: 0">Alert rules</div>
          <button class="btn small" onclick={addRule} disabled={!canManage}><Plus size={13} /> Add rule</button>
        </div>
        {#if rules.length === 0}
          <EmptyState title="No alert rules" message="Add a rule to decide which detections reach the inbox. For example: action drop, category proxy, confidence ≥ 0.9." />
        {/if}
        {#each rules as rule, index (rule.id)}
          <div class="card">
            <div class="row between top">
              <div class="row wrap">
                <label class="checkbox"><input type="checkbox" bind:checked={rule.enabled} disabled={!canManage} /> Enabled</label>
                <input class="input small" style="width: 230px" bind:value={rule.name} aria-label="Alert rule name" disabled={!canManage} />
                <span class="mono faint small">{rule.id}</span>
              </div>
              <button class="btn ghost icon small" title="Remove alert rule" aria-label={`Remove alert rule ${rule.name}`} onclick={() => removeRule(rule.id)} disabled={!canManage}><Trash2 size={13} /></button>
            </div>
            <div class="form-grid mt-12">
              <div class="field">
                <span class="label">Actions <span class="faint">(comma separated, empty = any)</span></span>
                <input class="input mono small" bind:value={rule.actions} placeholder="drop, reject" aria-label={`${rule.name} actions`} disabled={!canManage} />
              </div>
              <div class="field">
                <span class="label">Categories</span>
                <input class="input mono small" bind:value={rule.categories} placeholder="proxy" aria-label={`${rule.name} categories`} disabled={!canManage} />
              </div>
              <div class="field">
                <span class="label">Protocols</span>
                <input class="input mono small" bind:value={rule.protocols} placeholder="socks5, http-connect" aria-label={`${rule.name} protocols`} disabled={!canManage} />
              </div>
              <div class="field">
                <span class="label">Matched rule names</span>
                <input class="input mono small" bind:value={rule.rule_names} placeholder="builtin:auto-block-proxy" aria-label={`${rule.name} matched rule names`} disabled={!canManage} />
              </div>
              <div class="field">
                <span class="label">Minimum confidence</span>
                <input class="input small" type="number" min="0" max="1" step="0.01" bind:value={rule.min_confidence} aria-label={`${rule.name} minimum confidence`} disabled={!canManage} />
              </div>
              <div class="field">
                <span class="label">Cooldown seconds <span class="faint">(blank = default)</span></span>
                <input class="input small" type="number" min="0" max="86400" bind:value={rule.cooldown} placeholder={String(defaultCooldown)} aria-label={`${rule.name} cooldown seconds`} disabled={!canManage} />
              </div>
            </div>
          </div>
        {/each}
      </div>
    </section>

    <section class="panel">
      <div class="panel-head"><h3>Delivery log</h3><span class="muted small">{payload.deliveries.length}</span></div>
      <div class="table-wrap">
        <table class="data">
          <thead><tr><th>Time</th><th>Host</th><th>Status</th><th class="right">Attempts</th></tr></thead>
          <tbody>
            {#if payload.deliveries.length === 0}
              <tr><td colspan="4" class="empty-row">No webhook deliveries yet.</td></tr>
            {:else}
              {#each payload.deliveries as delivery (delivery.id)}
                <tr>
                  <td class="mono muted small">{formatTime(delivery.ts_ms)}</td>
                  <td class="mono small">{delivery.host}</td>
                  <td>
                    <span class="badge {delivery.status === 'delivered' ? 'ok' : delivery.status === 'failed' ? 'danger' : 'info'}">{delivery.status}</span>
                    {#if delivery.last_error}<div class="muted small wrap-any">{delivery.last_error}</div>{/if}
                  </td>
                  <td class="num">{delivery.attempts}</td>
                </tr>
              {/each}
            {/if}
          </tbody>
        </table>
      </div>
    </section>
  </div>

  <section class="panel mt-16">
    <div class="panel-head">
      <div class="row wrap">
        <h3>Inbox</h3>
        <span class="badge {payload.stats.unacknowledged ? 'warn' : 'ok'}">{payload.stats.unacknowledged} unacknowledged</span>
        {#if payload.stats.dropped_events > 0}<span class="badge danger">{payload.stats.dropped_events} dropped by full queue</span>{/if}
      </div>
      <div class="row wrap">
        <label class="checkbox small"><input type="checkbox" bind:checked={unackedOnly} /> Unacknowledged only</label>
        <button class="btn small" onclick={() => void acknowledgeAll()} disabled={!canManage || payload.stats.unacknowledged === 0}><CheckCheck size={13} /> Ack all</button>
      </div>
    </div>
    <div class="panel-body stack">
      {#if visibleAlerts.length === 0}
        <EmptyState title={payload.alerts.length ? 'Inbox is clear' : 'No alerts yet'} message={payload.alerts.length ? 'Every alert in the retained inbox has been acknowledged.' : 'Enable alerts and add a matching rule, or send a test alert.'} />
      {/if}
      {#each visibleAlerts as alert (alert.id)}
        <div class="card" style="border-left: 3px solid {alert.acknowledged ? 'var(--line-strong)' : 'var(--warn)'}">
          <div class="row between top wrap">
            <div class="row wrap">
              {#if alert.acknowledged}<span class="badge ok"><Check size={11} /> acknowledged</span>{:else}<span class="badge warn"><BellRing size={11} /> unacknowledged</span>{/if}
              <strong>{alert.rule_name}</strong>
              <span class="muted small">{formatDateTime(alert.ts_ms)}</span>
              {#if alert.webhook_queued}<span class="badge">webhook queued</span>{/if}
            </div>
            {#if !alert.acknowledged}
              <button class="btn small" onclick={() => void acknowledge(alert.id)} disabled={!canManage}><Check size={12} /> Acknowledge</button>
            {/if}
          </div>
          <div class="row wrap mt-8">
            <span class="pill {alert.event.action}">{alert.event.action}</span>
            <span class="mono small">{alert.event.src}:{alert.event.src_port} → {alert.event.dst}:{alert.event.dst_port}</span>
            <span class="muted small">{percent(alert.event.confidence)} confidence</span>
            {#each alert.event.protocols.slice(0, 3) as protocol}<span class="pill">{protocol}</span>{/each}
            {#each alert.event.categories.slice(0, 2) as category}<span class="pill heuristic">{category}</span>{/each}
          </div>
          {#if alert.event.evidence.length}
            <div class="small muted mt-8">{alert.event.evidence.slice(0, 2).join(' · ')}</div>
          {/if}
        </div>
      {/each}
    </div>
  </section>
{/if}
