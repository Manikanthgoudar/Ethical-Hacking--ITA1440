import type { Config } from 'tailwindcss'

const config: Config = {
  darkMode: ['class'],
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        // Brand
        navy: {
          950: '#060C18',
          900: '#0B1220',
          800: '#0F1A2E',
          700: '#162035',
          600: '#1E2D45',
        },
        cyan: {
          DEFAULT: '#22D3EE',
          hover: '#06B6D4',
        },
        // Severity
        critical: '#EF4444',
        high: '#F97316',
        medium: '#EAB308',
        low: '#3B82F6',
        pass: '#22C55E',
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'monospace'],
      },
      backgroundImage: {
        'gradient-radial': 'radial-gradient(var(--tw-gradient-stops))',
        'gradient-brand':
          'linear-gradient(135deg, #0B1220 0%, #0F1A2E 50%, #162035 100%)',
      },
      boxShadow: {
        'glow-cyan': '0 0 20px rgba(34, 211, 238, 0.3)',
        'glow-critical': '0 0 20px rgba(239, 68, 68, 0.3)',
        card: '0 1px 3px rgba(0,0,0,0.4), 0 1px 2px rgba(0,0,0,0.6)',
      },
      animation: {
        'pulse-slow': 'pulse 3s cubic-bezier(0.4,0,0.6,1) infinite',
        'spin-slow': 'spin 3s linear infinite',
      },
    },
  },
  plugins: [require('@tailwindcss/typography')],
}

export default config
