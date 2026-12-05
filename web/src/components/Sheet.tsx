// Detail panel on the right. In its own file so the pages that do not use it do not load the dialog code.
import * as React from 'react';
import * as D from '@radix-ui/react-dialog';
import { X } from 'lucide-react';

export function Sheet({ open, onClose, title, children }: { open: boolean; onClose: () => void; title: string; children: React.ReactNode }) {
  // Opened from a row, not from a Radix trigger: remember it so closing returns the focus there
  const from = React.useRef<HTMLElement | null>(null);
  return (
    <D.Root open={open} onOpenChange={o => { if (!o) onClose(); }}>
      <D.Portal>
        <D.Overlay className="fixed inset-0 z-40 bg-bg/70" />
        <D.Content aria-describedby={undefined} onOpenAutoFocus={() => { from.current = document.activeElement as HTMLElement; }}
          onCloseAutoFocus={e => { e.preventDefault(); from.current?.focus(); }} className="fixed inset-y-0 right-0 z-50 flex w-[min(640px,100vw)] flex-col border-l border-border bg-panel shadow-2xl outline-none">
          <div className="flex items-center gap-3 border-b border-border/60 px-5 py-3.5">
            <D.Title className="min-w-0 flex-1 truncate font-mono text-[15px] font-semibold">{title}</D.Title>
            <D.Close className="rounded p-1.5 text-fg-2 hover:bg-elevated hover:text-fg" aria-label="Close"><X className="size-4" /></D.Close>
          </div>
          <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">{children}</div>
        </D.Content>
      </D.Portal>
    </D.Root>
  );
}
