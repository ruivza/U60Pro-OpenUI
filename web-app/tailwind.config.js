/** @type {import('tailwindcss').Config} */
export default {
  darkMode: ['class', '[data-theme="dark"]'],
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        bg: 'rgb(var(--bg) / <alpha-value>)',
        surface: 'rgb(var(--surface) / <alpha-value>)',
        surface2: 'rgb(var(--surface-2) / <alpha-value>)',
        raised: 'rgb(var(--raised) / <alpha-value>)',
        line: 'rgb(var(--line) / <alpha-value>)',
        ink: 'rgb(var(--text) / <alpha-value>)',
        ink2: 'rgb(var(--text-2) / <alpha-value>)',
        ink3: 'rgb(var(--text-3) / <alpha-value>)',
        accent: 'rgb(var(--accent) / <alpha-value>)',
        ok: 'rgb(var(--ok) / <alpha-value>)',
        warn: 'rgb(var(--warn) / <alpha-value>)',
        danger: 'rgb(var(--danger) / <alpha-value>)',
      },
      borderRadius: {
        '3xl': '26px',
        '2xl': '22px',
        xl: '14px',
        lg: '11px',
      },
      // Hairlines and tints: border-line/8, bg-danger/8 and the like.
      opacity: {
        6: '0.06',
        8: '0.08',
        12: '0.12',
      },
      boxShadow: {
        card: '0 2px 16px rgb(var(--shadow) / 0.045), 0 0 0 0.5px rgb(var(--line) / 0.055)',
        float: '0 10px 28px rgb(var(--shadow) / 0.11), 0 0 0 0.5px rgb(var(--line) / 0.06)',
        pop: '0 14px 36px rgb(var(--shadow) / 0.20), 0 2px 8px rgb(var(--shadow) / 0.08)',
      },
      maxWidth: {
        shell: '72rem',
      },
    },
  },
  plugins: [],
}
