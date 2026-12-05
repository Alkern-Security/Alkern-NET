// Tokens come from CSS variables in src/index.css (RGB triples, so /opacity works).
const v = name => `rgb(var(--${name}) / <alpha-value>)`;
module.exports = {
  content: ['./src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        bg: v('bg'), surface: v('surface'), panel: v('panel'), 'panel-2': v('panel-2'), elevated: v('elevated'),
        border: v('border'), 'border-strong': v('border-strong'),
        fg: v('fg'), 'fg-2': v('fg-2'), muted: v('muted'),
        primary: { DEFAULT: v('primary'), fg: v('primary-fg'), text: v('primary-text') },
        critical: { DEFAULT: v('critical'), text: v('critical-text') },
        high: v('high'), medium: v('medium'), low: { DEFAULT: v('low'), text: v('low-text') },
        healthy: v('healthy'), brand: v('brand'), data: v('data'),
      },
      fontFamily: { sans: ['"Segoe UI"', 'system-ui', '-apple-system', 'sans-serif'], mono: ['ui-monospace', '"Cascadia Mono"', 'Consolas', 'monospace'] },
      fontSize: { '2xs': ['11px', '16px'] },
      borderRadius: { DEFAULT: '6px', lg: '10px' },
    },
  },
  plugins: [],
};
