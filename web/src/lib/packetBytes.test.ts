import { describe, expect, it } from 'vitest';
import type { PacketField } from './types';
import { projectedHeaderBytes, projectedAscii } from './packetBytes';

function field(name: string, value: string, offset: number, length: number, layer = 'TCP'): PacketField {
  return { layer, name, value, offset, length, parser_status: 'decoded', evidence_source: 'Axion packet parser', interpretation: '' };
}

describe('privacy-preserving packet header projections', () => {
  it('reconstructs only exact allowlisted fixed-width fields in network byte order', () => {
    const fields = [field('Source port', '4660', 2, 2), field('Flags', '0x18', 5, 1), field('Sequence', '305419896', 8, 4)];
    expect(projectedHeaderBytes(fields, 14)).toEqual([null, null, 0x12, 0x34, null, 0x18, null, null, 0x12, 0x34, 0x56, 0x78, null, null]);
    expect(projectedAscii(0x41)).toBe('A');
    expect(projectedAscii(0)).toBe('.');
    expect(projectedAscii(null)).toBe('•');
  });
  it('masks unsupported fields, payload-like values, invalid widths and unknown parser sources', () => {
    const values = [field('Authorization', '1234', 0, 2, 'HTTP'), field('Source', '192.0.2.1', 2, 4, 'IPv4'),
      field('Source port', '80', 6, 1), { ...field('Flags', '0x18', 7, 1), evidence_source: 'custom' }];
    expect(projectedHeaderBytes(values, 8)).toEqual(Array(8).fill(null));
  });
  it('fails closed on overflow, negative, fractional and out-of-range fields', () => {
    const values = [field('Flags', '0x100', 0, 1), field('Source port', '65536', 1, 2),
      field('Flags', '-1', 3, 1), field('Flags', '1.5', 4, 1), field('Window', '1', 7, 2),
      field('Flags', '3', -1, 1), field('Flags', '3', 2.5, 1)];
    expect(projectedHeaderBytes(values, 8)).toEqual(Array(8).fill(null));
    expect(projectedHeaderBytes([field('Flags', '3', 0, 1)], -1)).toEqual([]);
    expect(projectedHeaderBytes([], 1000000)).toHaveLength(128);
  });
  it('permanently masks conflicting byte overlaps regardless of field order', () => {
    const a = field('Source port', '4660', 0, 2);
    const b = field('Flags', '0xff', 1, 1);
    const c = field('Flags', '0x34', 1, 1);
    expect(projectedHeaderBytes([a, b, c], 2)).toEqual([0x12, null]);
    expect(projectedHeaderBytes([b, a, c], 2)).toEqual([0x12, null]);
  });
  it('masks missing fields and caps the view', () => {
    expect(projectedHeaderBytes([], 4)).toEqual([null, null, null, null]);
    expect(projectedHeaderBytes([field('Flags', '1', 127, 1)], 200)[127]).toBe(1);
    expect(projectedHeaderBytes([field('Source port', '1', 127, 2)], 200)[127]).toBeNull();
  });
});
