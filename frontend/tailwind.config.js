/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        ms: {
          blue: '#2563EB',
          'blue-deep': '#1D4ED8',
          'blue-light': '#EFF6FF',
          teal: '#0D9488',
          'teal-light': '#F0FDFA',
          canvas: '#F3F6FA',
          card: '#FFFFFF',
          secondary: '#F8FAFC',
          'text-primary': '#172033',
          'text-secondary': '#475569',
          'text-muted': '#64748B',
          border: '#DCE4EE',
          success: '#059669',
          warning: '#D97706',
          critical: '#E11D48',
        },
      },
      fontFamily: {
        sans: [
          '"Segoe UI"',
          'Inter',
          '-apple-system',
          'BlinkMacSystemFont',
          'system-ui',
          'Roboto',
          'sans-serif',
        ],
        mono: [
          '"Cascadia Code"',
          '"Consolas"',
          '"JetBrains Mono"',
          'ui-monospace',
          'SFMono-Regular',
          'Menlo',
          'monospace',
        ],
      },
      boxShadow: {
        'ms-sm': '0 1px 2px 0 rgba(23, 32, 51, 0.05)',
        'ms-card': '0 1px 3px 0 rgba(23, 32, 51, 0.07), 0 1px 2px -1px rgba(23, 32, 51, 0.05)',
        'ms-md': '0 4px 6px -1px rgba(23, 32, 51, 0.07), 0 2px 4px -2px rgba(23, 32, 51, 0.05)',
        'ms-lg': '0 10px 15px -3px rgba(23, 32, 51, 0.08), 0 4px 6px -4px rgba(23, 32, 51, 0.04)',
      },
    },
  },
  plugins: [],
}
