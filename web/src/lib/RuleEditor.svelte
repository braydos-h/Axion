<script lang="ts">
  import { ChevronRight, Save, X } from '@lucide/svelte';
  import Modal from './Modal.svelte';
  import type { Catalog, Rule } from './types';
  import { untrack } from 'svelte';
  import { parseList } from './format';
  import { fingerprintMatchers, fingerprintMatcherLabels } from './rules';

  let {
    rule,
    isNew,
    catalog,
    onsave,
    onclose,
  }: {
    rule: Rule;
    isNew: boolean;
    catalog: Catalog | null;
    onsave: (rule: Rule) => void;
    onclose: () => void;
  } = $props();

  const initial = untrack(() => structuredClone(rule));
  let name = $state(initial.name);
  let description = $state(initial.description ?? '');
  let enabled = $state(initial.enabled);
  let priority = $state(initial.priority);
  let action = $state(initial.action);
  let log = $state(initial.log);
  let srcCidrs = $state(initial.match.src_cidrs.join(', '));
  let dstCidrs = $state(initial.match.dst_cidrs.join(', '));
  let ports = $state(initial.match.ports.join(', '));
  let srcPorts = $state(initial.match.src_ports.join(', '));
  let transports = $state<string[]>([...initial.match.transports]);
  let protocols = $state(initial.match.protocols.join(', '));
  let categories = $state<string[]>([...initial.match.categories]);
  let sni = $state(initial.match.sni.join(', '));
  let dns = $state(initial.match.dns.join(', '));
  let fingerprints = $state(Object.fromEntries(fingerprintMatchers.map((key) => [key, initial.match[key]?.join(', ') ?? ''])));
  let direction = $state(initial.match.direction || 'either');
  let minConfidence = $state(Number((initial.match.min_confidence ?? 0).toFixed(4)));
  let maxConfidence = $state(initial.match.max_confidence === null || initial.match.max_confidence === undefined ? '' : String(Number(initial.match.max_confidence.toFixed(4))));
  let minBytes = $state(initial.match.min_bytes?.toString() ?? '');
  let minDuration = $state(initial.match.min_duration_ms?.toString() ?? '');
  let expiresLocal = $state(msToLocalInput(initial.expires_ms ?? null));
  let error = $state<string | null>(null);

  function msToLocalInput(ms: number | null | undefined): string {
    if (!ms || !Number.isFinite(ms)) return '';
    const date = new Date(ms);
    const pad = (n: number) => String(n).padStart(2, '0');
    return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
  }

  function localInputToMs(value: string): number | null {
    if (!value.trim()) return null;
    const ms = new Date(value).getTime();
    return Number.isFinite(ms) ? Math.round(ms) : NaN;
  }

  const allTransports = $derived(catalog?.transports ?? ['tcp', 'udp', 'icmp', 'icmpv6']);
  const allCategories = $derived(catalog?.categories ?? ['proxy', 'proxy_transport', 'obfuscation', 'encrypted', 'http', 'dns']);
  const availableFingerprints = $derived(fingerprintMatchers.filter((key) =>
    catalog?.match_fields.some((field) => field.key === key) || (initial.match[key]?.length ?? 0) > 0,
  ));

  function toggle(list: string[], value: string): string[] {
    return list.includes(value) ? list.filter((item) => item !== value) : [...list, value];
  }

  function optionalNumber(value: string): number | null {
    const trimmed = value.trim();
    if (!trimmed) return null;
    const parsed = Number(trimmed);
    return Number.isFinite(parsed) ? parsed : NaN;
  }

  function save() {
    error = null;
    if (!name.trim()) {
      error = 'Rule name is required.';
      return;
    }
    const parsedPorts = parseList(ports).map(Number);
    const parsedSrcPorts = parseList(srcPorts).map(Number);
    if ([...parsedPorts, ...parsedSrcPorts].some((port) => !Number.isInteger(port) || port < 0 || port > 65535)) {
      error = 'Ports must be integers from 0 to 65535.';
      return;
    }
    const maxConf = optionalNumber(maxConfidence);
    const minBytesParsed = optionalNumber(minBytes);
    const minDurationParsed = optionalNumber(minDuration);
    if (Number.isNaN(maxConf) || Number.isNaN(minBytesParsed) || Number.isNaN(minDurationParsed)) {
      error = 'Optional numeric constraints must be numbers.';
      return;
    }
    if (!(0 <= minConfidence && minConfidence <= 1)) {
      error = 'min_confidence must be between 0 and 1.';
      return;
    }
    if (maxConf !== null && (!(0 <= maxConf && maxConf <= 1) || maxConf < minConfidence)) {
      error = 'max_confidence must be between min_confidence and 1.';
      return;
    }
    if ((minBytesParsed !== null && minBytesParsed < 0) || (minDurationParsed !== null && minDurationParsed < 0)) {
      error = 'Byte and duration minimums cannot be negative.';
      return;
    }
    const expiresParsed = localInputToMs(expiresLocal);
    if (Number.isNaN(expiresParsed)) {
      error = 'Expiry must be a valid local date/time or empty.';
      return;
    }
    onsave({
      name: name.trim(),
      description: description.trim() || null,
      enabled,
      priority: Number.isFinite(Number(priority)) ? Math.trunc(Number(priority)) : 100,
      action,
      log,
      expires_ms: expiresParsed,
      match: {
        src_cidrs: parseList(srcCidrs),
        dst_cidrs: parseList(dstCidrs),
        ports: parsedPorts,
        src_ports: parsedSrcPorts,
        transports,
        protocols: parseList(protocols).map((item) => item.toLowerCase()),
        categories,
        sni: parseList(sni),
        dns: parseList(dns),
        ...Object.fromEntries(availableFingerprints.map((key) => [key, parseList(fingerprints[key])])),
        direction,
        min_confidence: minConfidence,
        max_confidence: maxConf,
        min_bytes: minBytesParsed,
        min_duration_ms: minDurationParsed,
      },
    });
  }
</script>

<Modal title={isNew ? 'New rule' : `Edit rule · ${rule.name}`} onclose={onclose} width="wide">
  <div class="stack">
    {#if error}<div class="notice danger">{error}</div>{/if}
    <div class="form-grid">
      <div class="field">
        <label for="rule-name">Rule name</label>
        <input id="rule-name" class="input" bind:value={name} placeholder="block-socks5" />
      </div>
      <div class="field">
        <label for="rule-description">Description <span class="faint">(optional)</span></label>
        <input id="rule-description" class="input" bind:value={description} placeholder="Why this rule exists" />
      </div>
      <div class="field">
        <label for="rule-action">Action</label>
        <select id="rule-action" class="select" bind:value={action}>
          <option value="monitor">monitor — note the flow, do not block</option>
          <option value="log">log — record an event</option>
          <option value="allow">allow — explicit allow decision</option>
          <option value="drop">drop — block when enforcement is active</option>
          <option value="reject">reject — enforced as DROP by NFQUEUE</option>
        </select>
      </div>
      <div class="field">
        <label for="rule-priority">Priority <span class="faint">(higher wins)</span></label>
        <input id="rule-priority" class="input" type="number" bind:value={priority} />
      </div>
      <div class="field">
        <label for="rule-expires">Expires at <span class="faint">(optional, local time)</span></label>
        <input id="rule-expires" class="input" type="datetime-local" bind:value={expiresLocal} />
        <span class="hint">Expired rules stop matching automatically — use for time-limited allow exceptions or temporary blocks.</span>
      </div>
      <div class="field span-2">
        <div class="row wrap" style="gap: 18px">
          <label class="checkbox"><input type="checkbox" bind:checked={enabled} /> Enabled</label>
          <label class="checkbox"><input type="checkbox" bind:checked={log} /> Emit a detection event when matched</label>
        </div>
        {#if action === 'allow'}
          <div class="hint">With allow_overrides enabled, ALLOW rules evaluate before higher-priority rules.</div>
        {/if}
      </div>
    </div>

    <div class="section-title" style="margin-top: 6px">Match clauses</div>
    <p class="hint" style="margin-top: -5px">Clauses are ANDed. Values in a field are ORed. Empty clauses match anything.</p>
    <div class="form-grid">
      <div class="field">
        <label for="rule-src">Source CIDRs</label>
        <input id="rule-src" class="input mono" bind:value={srcCidrs} placeholder="192.0.2.0/24, 2001:db8::/32" />
      </div>
      <div class="field">
        <label for="rule-dst">Destination CIDRs</label>
        <input id="rule-dst" class="input mono" bind:value={dstCidrs} placeholder="198.51.100.10/32" />
      </div>
      <div class="field">
        <label for="rule-ports">Ports <span class="faint">(either endpoint)</span></label>
        <input id="rule-ports" class="input mono" bind:value={ports} placeholder="443, 8443" />
      </div>
      <div class="field">
        <label for="rule-src-ports">Source ports</label>
        <input id="rule-src-ports" class="input mono" bind:value={srcPorts} placeholder="1024-65535 (use individual ports)" />
      </div>
      <div class="field">
        <label for="rule-protocols">Protocol labels</label>
        <input id="rule-protocols" class="input mono" bind:value={protocols} placeholder="socks5, http-connect, xray-vless" list="protocol-list" />
        <datalist id="protocol-list">
          {#each catalog?.protocols ?? [] as protocol}<option value={protocol}></option>{/each}
        </datalist>
      </div>
      <div class="field">
        <label for="rule-sni">SNI globs</label>
        <input id="rule-sni" class="input mono" bind:value={sni} placeholder="*.example.com" />
      </div>
      <div class="field">
        <label for="rule-dns">DNS globs</label>
        <input id="rule-dns" class="input mono" bind:value={dns} placeholder="*.tracker.example" />
      </div>
      {#if availableFingerprints.length > 0}
        <details class="disclosure span-2">
          <summary><ChevronRight size={15} aria-hidden="true" /> Handshake fingerprint clauses</summary>
          <div class="disclosure-content form-grid">
            <p class="hint span-2">Separate exact values with commas. A fingerprint match alone does not establish malicious activity.</p>
            {#each availableFingerprints as key (key)}
              <div class="field">
                <label for={`rule-${key}`}>{fingerprintMatcherLabels[key]}</label>
                <input id={`rule-${key}`} class="input mono" bind:value={fingerprints[key]} />
              </div>
            {/each}
          </div>
        </details>
      {/if}
      <div class="field">
        <label for="rule-direction">Direction</label>
        <select id="rule-direction" class="select" bind:value={direction}>
          <option value="either">Either direction</option>
          <option value="client_to_server">Client → server</option>
          <option value="server_to_client">Server → client</option>
        </select>
      </div>
      <div class="field span-2">
        <span class="label">Transports</span>
        <div class="row wrap">
          {#each allTransports as transport}
            <label class="checkbox">
              <input type="checkbox" checked={transports.includes(transport)} onchange={() => (transports = toggle(transports, transport))} />
              {transport}
            </label>
          {/each}
        </div>
      </div>
      <div class="field span-2">
        <span class="label">Categories</span>
        <div class="row wrap">
          {#each allCategories as category}
            <label class="checkbox">
              <input type="checkbox" checked={categories.includes(category)} onchange={() => (categories = toggle(categories, category))} />
              {category}
            </label>
          {/each}
        </div>
      </div>
      <div class="field">
        <label for="rule-min-conf">Minimum confidence</label>
        <div class="row">
          <input id="rule-min-conf" class="input" type="number" min="0" max="1" step="0.01" bind:value={minConfidence} />
          <input type="range" min="0" max="1" step="0.01" bind:value={minConfidence} style="flex: 1" aria-label="Minimum confidence slider" />
        </div>
      </div>
      <div class="field">
        <label for="rule-max-conf">Maximum confidence <span class="faint">(optional)</span></label>
        <input id="rule-max-conf" class="input" type="number" min="0" max="1" step="0.01" bind:value={maxConfidence} placeholder="1.0" />
      </div>
      <div class="field">
        <label for="rule-min-bytes">Minimum flow bytes <span class="faint">(optional)</span></label>
        <input id="rule-min-bytes" class="input" type="number" min="0" bind:value={minBytes} placeholder="0" />
      </div>
      <div class="field">
        <label for="rule-min-duration">Minimum duration ms <span class="faint">(optional)</span></label>
        <input id="rule-min-duration" class="input" type="number" min="0" bind:value={minDuration} placeholder="0" />
      </div>
    </div>

    <div class="row between" style="margin-top: 6px">
      <button class="btn" type="button" onclick={onclose}><X size={14} /> Cancel</button>
      <button class="btn primary" type="button" onclick={save}><Save size={14} /> {isNew ? 'Add to draft' : 'Update draft'}</button>
    </div>
  </div>
</Modal>
