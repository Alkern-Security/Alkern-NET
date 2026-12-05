import * as React from 'react';

/** Tiny global store (useSyncExternalStore): audit state must survive page changes, as it did in the old single page. */
export function createStore<S extends object>(init: S) {
  let state = init;
  const listeners = new Set<() => void>();
  const subscribe = (cb: () => void) => { listeners.add(cb); return () => { listeners.delete(cb); }; };
  return {
    get: () => state,
    set(patch: Partial<S> | ((s: S) => Partial<S>)) {
      state = { ...state, ...(typeof patch === 'function' ? patch(state) : patch) };
      listeners.forEach(l => l());
    },
    use: () => React.useSyncExternalStore(subscribe, () => state),
  };
}
