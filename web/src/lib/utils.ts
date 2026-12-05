import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';

export const cn = (...inputs: ClassValue[]) => twMerge(clsx(inputs));

/** Keyboard use of a clickable table row: Tab reaches it, Enter or Space opens it. */
export const rowKeys = {
  tabIndex: 0,
  onKeyDown: (e: { key: string; preventDefault: () => void; currentTarget: { click: () => void } }) => {
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); e.currentTarget.click(); }
  },
};
