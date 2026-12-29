import {
  columnVisible, defaultDisplayPreferences, optionalColumns, readDisplayPreferences, sectionOpen,
  setScopeSections, type DisplayMode, type DisplayScope, type TableScope,
} from './display';

const key = 'axion.display.v1';
let preferences = $state(defaultDisplayPreferences());

function save(next: typeof preferences) {
  preferences = next;
  try {
    localStorage.setItem(key, JSON.stringify(next));
  } catch {
    // In-memory preferences remain usable with storage disabled or full.
  }
}

export const display = {
  init() {
    try {
      preferences = readDisplayPreferences(localStorage.getItem(key));
    } catch {
      // Storage can be disabled by browser policy.
    }
  },
  get mode() { return preferences.mode; },
  setMode(mode: DisplayMode) {
    if (mode !== preferences.mode) save({ ...preferences, mode, sections: {} });
  },
  open(scope: DisplayScope, section: string) { return sectionOpen(preferences, scope, section); },
  setOpen(scope: DisplayScope, section: string, open: boolean) {
    if (open !== sectionOpen(preferences, scope, section)) {
      save({ ...preferences, sections: { ...preferences.sections, [`${scope}.${section}`]: open } });
    }
  },
  setAll(scope: DisplayScope, open: boolean) {
    save(setScopeSections(preferences, scope, open));
  },
  column(scope: TableScope, column: string) { return columnVisible(preferences, scope, column); },
  visibleColumns(scope: TableScope) {
    return Object.keys(optionalColumns[scope]).filter((column) => columnVisible(preferences, scope, column)).length;
  },
  setColumn(scope: TableScope, column: string, visible: boolean) {
    save({ ...preferences, columns: { ...preferences.columns, [`${scope}.${column}`]: visible } });
  },
  reset() { save(defaultDisplayPreferences()); },
};
