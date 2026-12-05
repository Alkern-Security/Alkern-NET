// Small own toast (bottom right, 3.5 s), same tones as the Pill component.
import { createStore } from '@/lib/store';
import { cn } from '@/lib/utils';

type Toast = { id: number; text: string; type: 'info' | 'success' | 'error' };
const store = createStore<{ list: Toast[] }>({ list: [] });
let seq = 0;

export function toast(text: string, type: Toast['type'] = 'info') {
  const id = ++seq;
  store.set(s => ({ list: [...s.list, { id, text, type }].slice(-5) }));
  if (type !== 'error') setTimeout(() => store.set(s => ({ list: s.list.filter(t => t.id !== id) })), 3500);
}

const close = (id: number) => store.set(s => ({ list: s.list.filter(t => t.id !== id) }));

const TONE = { info: 'border-l-primary', success: 'border-l-healthy', error: 'border-l-critical' };
export function Toaster() {
  const { list } = store.use();
  return (
    <div className="pointer-events-none fixed bottom-4 right-4 z-50 flex w-[min(420px,calc(100vw-2rem))] flex-col gap-2" aria-live="polite">
      {list.map(t => (
        <div key={t.id} role={t.type === 'error' ? 'alert' : 'status'}
          className={cn('pointer-events-auto flex items-start gap-2 rounded border border-l-4 border-border bg-elevated px-3 py-2 text-xs text-fg shadow-2xl', TONE[t.type])}><span className="flex-1">{t.text}</span><button type="button" onClick={() => close(t.id)} aria-label="Dismiss" className="grid size-6 place-items-center rounded text-fg-2 hover:text-fg">×</button></div>
      ))}
    </div>
  );
}
