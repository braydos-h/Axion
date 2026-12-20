import { writable } from 'svelte/store';

export const liveAnnouncement = writable<{ id: number; text: string }>({ id: 0, text: '' });

let sequence = 0;

/** Announce a concise status message once through the layout's polite live region. */
export function announce(text: string): void {
  sequence += 1;
  liveAnnouncement.set({ id: sequence, text });
}
