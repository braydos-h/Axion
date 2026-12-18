export type ToastKind = 'info' | 'ok' | 'warn' | 'error';

export interface Toast {
  id: number;
  message: string;
  kind: ToastKind;
}

class ToastStore {
  items = $state<Toast[]>([]);
  private nextId = 1;

  push(message: string, kind: ToastKind = 'info', timeout = 4500): number {
    const id = this.nextId++;
    this.items.push({ id, message, kind });
    if (timeout > 0) {
      setTimeout(() => this.dismiss(id), timeout);
    }
    return id;
  }

  ok(message: string) {
    return this.push(message, 'ok');
  }

  error(message: string) {
    return this.push(message, 'error', 7000);
  }

  warn(message: string) {
    return this.push(message, 'warn', 6000);
  }

  dismiss(id: number) {
    const index = this.items.findIndex((toast) => toast.id === id);
    if (index >= 0) this.items.splice(index, 1);
  }
}

export const toasts = new ToastStore();
