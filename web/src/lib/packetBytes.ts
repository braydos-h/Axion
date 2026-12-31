import type { PacketField } from './types';

/**
 * Exact projections of fields whose decoded value fully determines their bytes.
 * No raw packet data is read or requested. A field outside this reviewed
 * allowlist, or with an invalid value/range, remains masked.
 */
const FIXED_WIDTH: Readonly<Record<string, number>> = {
  'Ethernet/EtherType': 2,
  'VLAN/Encapsulated EtherType': 2,
  'IPv4/Total length': 2,
  'IPv4/Time to live': 1,
  'IPv6/Payload length': 2,
  'IPv6/Next header': 1,
  'IPv6/Hop limit': 1,
  'TCP/Source port': 2,
  'TCP/Destination port': 2,
  'TCP/Sequence': 4,
  'TCP/Acknowledgment': 4,
  'TCP/Flags': 1,
  'TCP/Window': 2,
  'UDP/Source port': 2,
  'UDP/Destination port': 2,
  'ICMP/Type': 1,
  'ICMP/Code': 1,
};

export function projectedHeaderBytes(fields: readonly PacketField[], capturedLength: number): (number | null)[] {
  const size = Number.isSafeInteger(capturedLength) && capturedLength > 0 ? Math.min(capturedLength, 128) : 0;
  const result: (number | null)[] = Array(size).fill(null);
  const conflicts = new Set<number>();
  for (const field of fields) {
    const key = `${field.layer}/${field.name}`;
    if (!Object.prototype.hasOwnProperty.call(FIXED_WIDTH, key)) continue;
    const width = FIXED_WIDTH[key];
    if (field.parser_status !== 'decoded' || field.evidence_source !== 'Axion packet parser' ||
        field.length !== width || !Number.isSafeInteger(field.offset) || field.offset < 0 ||
        field.offset + width > size || typeof field.value !== 'string') continue;
    const raw = field.value.trim();
    if (!/^(?:\d+|0x[0-9a-f]+)$/i.test(raw)) continue;
    const value = Number(raw);
    if (!Number.isSafeInteger(value) || value < 0 || value >= 2 ** (width * 8)) continue;
    for (let index = 0; index < width; index++) {
      const offset = field.offset + index;
      const byte = Math.floor(value / 2 ** ((width - index - 1) * 8)) % 256;
      if (conflicts.has(offset)) continue;
      if (result[offset] !== null && result[offset] !== byte) {
        result[offset] = null;
        conflicts.add(offset);
      } else result[offset] = byte;
    }
  }
  return result;
}

/** Printable ASCII from an allowed projected byte only; null is always masked. */
export function projectedAscii(value: number | null): string {
  return value === null ? '•' : value >= 0x20 && value <= 0x7e ? String.fromCharCode(value) : '.';
}
