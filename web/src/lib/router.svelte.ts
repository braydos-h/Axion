export interface Route {
  path: string;
  query: Record<string, string>;
}

function parseHash(hash: string): Route {
  const raw = hash.replace(/^#\/?/, '');
  const [pathPart, queryPart = ''] = raw.split('?');
  const query: Record<string, string> = {};
  const params = new URLSearchParams(queryPart);
  for (const [key, value] of params.entries()) {
    if (value !== '') query[key] = value;
  }
  return { path: pathPart || 'overview', query };
}

class Router {
  hash = $state(typeof window !== 'undefined' ? window.location.hash : '#/overview');

  get route(): Route {
    return parseHash(this.hash);
  }

  navigate(path: string, query?: Record<string, string | number | null | undefined>, replace = false) {
    const params = new URLSearchParams();
    if (query) {
      for (const [key, value] of Object.entries(query)) {
        if (value !== undefined && value !== null && value !== '') {
          params.set(key, String(value));
        }
      }
    }
    const qs = params.toString();
    const hash = `#/${path.replace(/^\/+/, '')}${qs ? `?${qs}` : ''}`;
    if (hash === this.hash) return;
    if (replace) {
      history.replaceState(null, '', hash);
    } else {
      window.location.hash = hash;
    }
    // Keep the reactive route in sync synchronously so callers can chain
    // setQuery()/navigate() operations without waiting for hashchange.
    this.hash = hash;
  }

  setQuery(updates: Record<string, string | number | null | undefined>, replace = true) {
    const { path, query } = this.route;
    const next: Record<string, string> = { ...query };
    for (const [key, value] of Object.entries(updates)) {
      if (value === undefined || value === null || value === '') {
        delete next[key];
      } else {
        next[key] = String(value);
      }
    }
    this.navigate(path, next, replace);
  }
}

export const router = new Router();

if (typeof window !== 'undefined') {
  const syncHash = () => {
    router.hash = window.location.hash || '#/overview';
    const { path, query } = router.route;
    if (path === 'system' && query.tab === 'config') router.navigate('settings', query, true);
  };
  window.addEventListener('hashchange', syncHash);
  if (!window.location.hash) {
    history.replaceState(null, '', '#/overview');
  }
  syncHash();
}
