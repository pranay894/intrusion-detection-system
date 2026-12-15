/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  theme: {
    extend: {
      colors: {
        surface: {
          DEFAULT: '#0b0f19',
          card: '#111827',
          hover: '#1f2937',
          border: '#374151',
        },
        severity: {
          critical: '#dc2626',
          high: '#ea580c',
          medium: '#d97706',
          low: '#16a34a',
          info: '#2563eb',
        },
        accent: {
          green: '#16a34a',
          amber: '#d97706',
          red: '#dc2626',
          blue: '#2563eb',
        },
      },
    },
  },
  plugins: [],
}
