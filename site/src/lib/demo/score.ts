export function clamp01(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.min(1, Math.max(0, value));
}

export function formatScore(score: number | null | undefined): string {
  if (score === null || score === undefined || !Number.isFinite(score)) return 'Not supplied';
  return clamp01(score).toFixed(2);
}

export function formatThreshold(threshold: number): string {
  if (!Number.isFinite(threshold)) return '0.00';
  return clamp01(threshold).toFixed(2);
}

/** CSS percentage for a linear 0..1 scale. Preserves zero as a valid position. */
export function percentPosition(value: number): string {
  return `${(clamp01(value) * 100).toFixed(2)}%`;
}

export function formatFrameBytes(bytes: number[] | null | undefined): string {
  if (!bytes || bytes.length === 0) return 'Not supplied';
  return bytes.map((value) => `${value} B`).join(', ');
}

export function formatBytesShort(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return 'Not supplied';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

export function formatScoreWord(score: number | null | undefined): string {
  if (score === null || score === undefined || !Number.isFinite(score)) return 'no proxy score supplied';
  return `proxy score ${formatScore(score)}`;
}
