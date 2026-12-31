<script lang="ts">
  import type { PacketField, PacketObservation } from './types';
  import { projectedHeaderBytes, projectedAscii } from './packetBytes';

  let { packets, omitted }: { packets: PacketObservation[]; omitted: number } = $props();
  let selected = $state(0);
  let query = $state('');
  let page = $state(0);
  let speed = $state(1);
  let playing = $state(false);
  let presentation = $state(false);
  let selectedField = $state<PacketField | null>(null);
  let selectedByte = $state<number | null>(null);
  let jumpTo = $state(1);
  let jumpStatus = $state('');
  let sort = $state('capture');
  let container: HTMLElement;
  const pageSize = 25;
  let filtered = $derived(packets.filter((packet) =>
    `${packet.ordinal} ${packet.source ?? ''} ${packet.destination ?? ''} ${packet.transport ?? ''} ${packet.status} ${packet.ordinal <= selected + 1 ? packet.protocols.join(' ') : ''}`.toLowerCase().includes(query.trim().toLowerCase())
  ));
  let current = $derived(packets[selected]);
  let pageCount = $derived(Math.max(1, Math.ceil(filtered.length / pageSize)));
  let ordered = $derived(sort === 'reverse' ? [...filtered].reverse() : sort === 'length' ? [...filtered].sort((a, b) => b.captured_bytes - a.captured_bytes || a.ordinal - b.ordinal) : filtered);
  let visible = $derived(ordered.slice(page * pageSize, (page + 1) * pageSize));
  let groups = $derived([...new Set((current?.fields ?? []).map(f => f.layer))]);
  let projected = $derived(projectedHeaderBytes(current?.fields ?? [], current?.captured_bytes ?? 0));
  let byteRows = $derived(Array.from({ length: Math.ceil(Math.min(current?.captured_bytes ?? 0, 128) / 16) }, (_, index) => index * 16));
  let flowTimeline = $derived(current?.flow_id == null ? [] : packets.filter(p => p.flow_id === current.flow_id && p.ordinal <= current.ordinal).slice(-25));
  function timelineLabel(packet: PacketObservation): string {
    const flags = packet.tcp_flags ?? 0;
    const handshake = flags & 2 ? (flags & 16 ? 'SYN/ACK observed' : 'SYN observed') : flags & 1 ? 'FIN observed' : flags & 4 ? 'RST observed' : '';
    const segment = packet.tcp_reassembly?.segment_observation?.replaceAll('_', ' ') ?? '';
    const history = packets.slice(0, Math.max(0, packet.ordinal - 1)).filter(p => p.flow_id === packet.flow_id);
    const prior = history.at(-1);
    const signature = (p: PacketObservation) => p.findings.map(f => `${f.protocol}:${f.evidence_strength}:${f.confidence}:${f.handshake_stage}:${f.reason_codes.join(',')}`).join('|');
    const evidence = packet.findings.length && !history.some(p => p.findings.length) ? 'first finding observed' : prior && signature(prior) !== signature(packet) ? 'evidence changed' : '';
    const policy = prior && (prior.decision !== packet.decision || prior.matched_rule !== packet.matched_rule) ? 'policy changed' : !prior ? 'initial policy evaluated' : '';
    return [handshake, segment, evidence, policy, `policy ${packet.decision} (simulated)`].filter(Boolean).join(' · ');
  }
  $effect(() => { const ordinal = current?.ordinal; if (ordinal !== undefined) { selectedField = null; selectedByte = null; jumpTo = ordinal; } });

  $effect(() => {
    if (!playing || selected >= packets.length - 1) {
      if (playing && selected >= packets.length - 1) playing = false;
      return;
    }
    const now = packets[selected].relative_ms;
    const next = packets[selected + 1].relative_ms;
    // Missing timestamps do not imply simultaneous arrival. Use an explicit
    // fallback interval; never infer analysis state from a later packet.
    const delay = now === null || next === null ? 500 : Math.max(0, next - now);
    const timer = window.setTimeout(() => { selected += 1; }, Math.max(25, Math.min(5000, delay / speed)));
    return () => window.clearTimeout(timer);
  });

  function select(packet: PacketObservation) {
    const index = packets.indexOf(packet);
    if (index >= 0) selected = index;
  }
  function jump(predicate: (packet: PacketObservation) => boolean) {
    const index = packets.findIndex(predicate);
    if (index >= 0) { selected = index; jumpStatus = ''; }
    else jumpStatus = 'No matching observation was retained in this timeline.';
  }
  function chooseField(field: PacketField) { selectedField = field; selectedByte = field.offset; }
  function chooseByte(offset: number) {
    selectedByte = offset;
    selectedField = (current?.fields ?? []).find(field => offset >= field.offset && offset < field.offset + field.length) ?? null;
  }
  function moveByte(event: KeyboardEvent, offset: number) {
    const delta = event.key === 'ArrowRight' ? 1 : event.key === 'ArrowLeft' ? -1 : event.key === 'ArrowDown' ? 16 : event.key === 'ArrowUp' ? -16 : 0;
    if (!delta) return;
    event.preventDefault();
    const next = Math.min(Math.min(current?.captured_bytes ?? 0, 128) - 1, Math.max(0, offset + delta));
    chooseByte(next);
    document.getElementById(`packet-byte-${next}`)?.focus();
  }
  async function fullscreen() {
    if (document.fullscreenElement) await document.exitFullscreen();
    else await container.requestFullscreen();
  }
</script>

<section class:present={presentation} class="explorer mt-12" bind:this={container} aria-label="Offline Packet Explorer">
  <div class="row between wrap">
    <div><h3>Packet Explorer</h3><p class="muted small">Capture-order state from Axion’s offline parser and engine. Policy decisions are simulated; no packet was enforced.</p></div>
    <div class="row wrap"><button class="btn small" onclick={() => presentation = !presentation} aria-pressed={presentation}>Presentation {presentation ? 'on' : 'off'}</button><button class="btn small" onclick={() => void fullscreen()}>Fullscreen</button></div>
  </div>
  {#if packets.length === 0}
    <p class="notice info">No packet timeline is available for this report. Run a new PCAP analysis to create one.</p>
  {:else}
    <p class="notice info small">Showing {packets.length} capture-order packets{omitted ? `; ${omitted} additional packets were processed but omitted from this bounded timeline` : ''}. Raw bytes and payloads are not retained. Findings are scores, not calibrated probabilities.</p>
    <div class="row wrap controls" aria-label="Playback controls">
      <button class="btn small" onclick={() => { selected = 0; playing = false; }}>Restart</button>
      <button class="btn small" disabled={selected === 0} onclick={() => { selected -= 1; }}>Previous</button>
      <button class="btn small" onclick={() => { if (selected === packets.length - 1) selected = 0; playing = !playing; }}>{playing ? 'Pause' : 'Play'}</button>
      <button class="btn small" disabled={selected >= packets.length - 1} onclick={() => { selected += 1; }}>Next</button>
      <label>Speed <select class="input" bind:value={speed} aria-label="Playback speed"><option value={0.25}>0.25×</option><option value={0.5}>0.5×</option><option value={1}>1×</option><option value={2}>2×</option><option value={5}>5×</option><option value={10}>10×</option></select></label>
      <button class="btn small" onclick={() => jump((p) => p.findings.length > 0)}>First finding</button>
      <button class="btn small" onclick={() => jump((p) => !!p.matched_rule)}>First matched policy</button>
      <label class="small">Jump to packet <input class="input" type="number" min="1" max={packets.length} bind:value={jumpTo} style="width: 6rem" /></label><button class="btn small" onclick={() => { if (Number.isInteger(jumpTo) && jumpTo >= 1 && jumpTo <= packets.length) { selected = jumpTo - 1; playing = false; } }}>Go</button>
    </div>
    {#if jumpStatus}<p role="status" class="small muted">{jumpStatus}</p>{/if}
    <label class="scrub">Packet {selected + 1} of {packets.length}
      <input type="range" min="0" max={packets.length - 1} bind:value={selected} aria-label="Scrub packet timeline" />
    </label>
    <div class="grid main-side mt-12">
      <div>
        <label class="small">Search packets <input class="input" type="search" bind:value={query} oninput={() => page = 0} placeholder="Address, protocol or packet number" /></label>
        <label class="small">Sort packets <select class="input" bind:value={sort} onchange={() => page = 0}><option value="capture">Capture order</option><option value="reverse">Reverse capture order</option><option value="length">Captured length (largest first)</option></select></label>
        <div class="table-wrap mt-8"><table class="data"><thead><tr><th>#</th><th>Relative time</th><th>Source → destination</th><th>Transport</th><th>Protocol</th><th>Bytes</th></tr></thead>
          <tbody>{#each visible as packet (packet.ordinal)}
            <tr class:selected={current?.ordinal === packet.ordinal}><td><button class="btn small" onclick={() => select(packet)} aria-label={`Select packet ${packet.ordinal}`} aria-pressed={current?.ordinal === packet.ordinal}>{packet.ordinal}</button></td><td>{packet.relative_ms === null ? 'unavailable' : `${packet.relative_ms} ms`}</td><td class="mono small">{packet.source ?? '—'} → {packet.destination ?? '—'}</td><td>{packet.transport ?? '—'}</td><td>{packet.ordinal > (current?.ordinal ?? 0) ? 'not yet replayed' : packet.protocols.join(', ') || 'unclassified'}</td><td>{packet.captured_bytes}</td></tr>
          {:else}<tr><td colspan="6">No matching packets.</td></tr>{/each}</tbody>
        </table></div>
        <div class="row wrap mt-8"><button class="btn small" disabled={page === 0} onclick={() => page -= 1}>Previous page</button><span class="small">Page {page + 1} of {pageCount}</span><button class="btn small" disabled={page + 1 >= pageCount} onclick={() => page += 1}>Next page</button></div>
      </div>
      <div class="card" aria-live="polite">
        {#if current}
          <h3>Packet {current.ordinal}</h3>
          <dl class="kv mt-8"><dt>Parser</dt><dd>{current.status} · {current.link_type}{current.truncated ? ' · truncated' : ''}</dd><dt>Flow</dt><dd>{current.flow_id ?? 'unavailable'}</dd><dt>Length</dt><dd>{current.captured_bytes} captured / {current.original_bytes} original bytes</dd><dt>TCP flags</dt><dd>{current.tcp_flags === null ? 'unavailable' : `0x${current.tcp_flags.toString(16).padStart(2, '0')}`}</dd><dt>Direction</dt><dd>{current.direction?.replaceAll('_', ' ') ?? 'unavailable'}</dd><dt>Classification</dt><dd>{current.protocols.join(', ') || 'insufficient evidence'}</dd><dt>Policy decision</dt><dd>{current.decision} · {current.matched_rule ?? 'default'} · simulated</dd></dl>
          <h4 class="mt-12">Recorded policy explanation</h4>
          <p class="small">Reason codes: {current.decision_reason_codes?.join(', ') || 'unavailable'}.</p>
          <p class="small">Matched finding: {current.matched_protocol ?? 'none recorded'}{current.matched_confidence != null ? ` · score ${current.matched_confidence.toFixed(2)}` : ''}.</p>
          {#each current.findings as finding}
            <details class="mt-8"><summary>{finding.protocol} · {finding.evidence_strength} · score {finding.confidence.toFixed(2)}</summary><p>Stage: {finding.handshake_stage}. Reasons: {finding.reason_codes.join(', ') || 'none recorded'}.</p><p>{finding.limitation}</p><p>Automatic action eligible: {finding.auto_action_eligible ? 'yes' : 'no'}.</p></details>
          {/each}
          {#if current.tcp_reassembly}
            <h4 class="mt-12">TCP stream reassembly at this packet</h4>
            <dl class="kv small"><dt>Client → server</dt><dd>{current.tcp_reassembly.client.contiguous_bytes} contiguous, {current.tcp_reassembly.client.pending_bytes} pending bytes{current.tcp_reassembly.client.truncated ? ' · truncated' : ''}</dd><dt>Server → client</dt><dd>{current.tcp_reassembly.server.contiguous_bytes} contiguous, {current.tcp_reassembly.server.pending_bytes} pending bytes{current.tcp_reassembly.server.truncated ? ' · truncated' : ''}</dd><dt>Observed sequence</dt><dd>{current.tcp_reassembly.segment_observation.replaceAll('_', ' ')}</dd></dl>
            <p class="small muted">A gap is an observed sequence gap; a covered range can be a retransmission, duplicate capture or conflicting data. Payload bytes are not compared. Earlier missing traffic and capture loss are unknown.</p>
          {/if}
          {#if flowTimeline.length}
            <h4 class="mt-12">Observed flow timeline</h4><p class="small muted">Most recent {flowTimeline.length} retained packets for this flow through packet {current.ordinal}; later state is not shown.</p>
            <ol class="flow-timeline">{#each flowTimeline as item (item.ordinal)}<li><button class="btn small" onclick={() => select(item)}>#{item.ordinal}</button> <span class="small">{item.relative_ms === null ? 'time unavailable' : `${item.relative_ms} ms`} · {item.direction?.replaceAll('_', ' ') ?? 'direction unavailable'} · {timelineLabel(item)}</span></li>{/each}</ol>
          {/if}
          <h4 class="mt-12">Decoded protocol fields</h4>
          {#each groups as layer}
            <details class="mt-8"><summary>{layer}</summary>
              {#each (current.fields ?? []).filter(f => f.layer === layer) as field}
                <button class="field btn small" aria-pressed={selectedField === field} onclick={() => chooseField(field)}>{field.name}: {field.value} <span class="muted">@ {field.offset}, {field.length} byte{field.length === 1 ? '' : 's'}</span></button>
              {/each}
            </details>
          {:else}<p class="muted small">No decoded header fields are available for this packet.</p>{/each}
          {#if selectedField}<p role="status" class="small">{selectedField.interpretation} · {selectedField.parser_status} · {selectedField.evidence_source}. Bytes {selectedField.offset}–{selectedField.offset + selectedField.length - 1}.</p>{/if}
          <details class="mt-12"><summary>Redacted byte map</summary>
            <p class="small muted">Values shown in hexadecimal and ASCII are projections reconstructed from explicitly allowlisted decoded header fields, not raw captured bytes. All other values are masked. Select a field or use arrow keys to navigate; this bounded map covers at most 128 offsets.</p>
            <div class="byte-map" aria-label="Redacted packet byte offsets">
              {#each byteRows as row}
                <div class="byte-row"><span class="mono offset">{row.toString(16).padStart(4, '0')}</span>
                  {#each Array.from({length: Math.min(16, current.captured_bytes - row)}, (_, i) => row + i) as offset}
                    <button id={`packet-byte-${offset}`} class:selected-byte={selectedByte === offset} class:field-byte={!!selectedField && offset >= selectedField.offset && offset < selectedField.offset + selectedField.length} aria-label={`Byte offset ${offset}, ${projected[offset] === null ? 'redacted' : 'projected'}`} aria-pressed={selectedByte === offset} onclick={() => chooseByte(offset)} onkeydown={(e) => moveByte(e, offset)}>{projected[offset] === null ? '••' : projected[offset].toString(16).padStart(2, '0')}</button>
                  {/each}
                  <span class="mono muted" aria-label="ASCII projections and redactions">{projected.slice(row, row + 16).map(projectedAscii).join('')}</span>
                </div>
              {/each}
            </div>
            {#if current.captured_bytes > 128}<p class="small muted">{current.captured_bytes - 128} additional captured bytes omitted from this bounded view.</p>{/if}
            {#if current.truncated}<p class="small warn">This packet is truncated; missing bytes are unavailable.</p>{/if}
          </details>
          <p class="muted small mt-8">Full rule-by-rule Decision Trace is unavailable in this metadata-only timeline. Encrypted and unsupported regions are masked like all payload data.</p>
        {/if}
      </div>
    </div>
  {/if}
</section>

<style>
  .explorer:fullscreen { overflow: auto; padding: 2rem; background: var(--bg); }
  .present { font-size: 1.2rem; }
  .present .small { font-size: 1rem; }
  .controls { margin: 1rem 0; gap: .4rem; }
  .scrub { display: flex; flex-direction: column; gap: .3rem; }
  .scrub input { width: 100%; }
  .field { display: block; width: 100%; text-align: left; margin: .25rem 0; white-space: normal; }
  .byte-map { overflow-x: auto; }
  .byte-row { display: flex; align-items: center; gap: .15rem; min-width: max-content; }
  .byte-row button { color: var(--muted); background: transparent; border: 1px solid transparent; padding: .1rem .2rem; font-family: monospace; }
  .byte-row button.field-byte { background: var(--accent-soft, #29476b); color: var(--text); }
  .byte-row button.selected-byte { outline: 2px solid var(--accent); }
  .offset { min-width: 3.5rem; }
  .flow-timeline { padding-left: 1.4rem; max-height: 20rem; overflow-y: auto; }
  .flow-timeline li { margin: .4rem 0; }
</style>
