<script lang="ts">
  import { session } from './session.svelte';
  import { KeyRound, ShieldCheck } from '@lucide/svelte';

  let token = $state('');
  let submitting = $state(false);

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (submitting) return;
    submitting = true;
    const ok = await session.login(token);
    submitting = false;
    if (ok) {
      token = '';
      window.location.reload();
    }
  }
</script>

<div class="login-wrap">
  <div class="login-card">
    <div class="brand" style="padding: 0">
      <div class="brand-mark">
        <svg width="22" height="22" viewBox="0 0 64 64" aria-hidden="true">
          <path d="M14 42 L29 18 L39 34 L50 20" fill="none" stroke="var(--accent)" stroke-width="5" stroke-linecap="round" stroke-linejoin="round" />
          <circle cx="39" cy="34" r="5" fill="var(--warn)" />
        </svg>
      </div>
      <div>
        <div class="brand-name">AXION</div>
        <div class="brand-sub">Network evidence console</div>
      </div>
    </div>
    <h1>Unlock the console</h1>
    <p>
      This Axion instance requires its management token. The token is exchanged for a short-lived
      session cookie and is not saved in browser storage.
    </p>
    <form onsubmit={submit}>
      <div class="field">
        <label for="login-token">Management token</label>
        <div class="row">
          <KeyRound size={16} class="muted" />
          <input
            id="login-token"
            class="input"
            type="password"
            autocomplete="off"
            placeholder="api.token or AXION_API_TOKEN"
            bind:value={token}
            disabled={submitting}
          />
        </div>
      </div>
      {#if session.loginError}
        <div class="notice danger" role="alert">{session.loginError}</div>
      {/if}
      <button class="btn primary full" type="submit" disabled={submitting || !token.trim()}>
        {#if submitting}<span class="spinner"></span>{/if}
        {submitting ? 'Unlocking…' : 'Unlock console'}
      </button>
    </form>
    <div class="row muted small mt-16">
      <ShieldCheck size={14} />
      <span>Token exchange is same-origin, rate-limited and CSRF-protected.</span>
    </div>
    {#if session.error}
      <div class="notice danger mt-12">{session.error}</div>
    {/if}
  </div>
</div>
