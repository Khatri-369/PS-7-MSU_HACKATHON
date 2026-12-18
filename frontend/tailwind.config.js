/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx,ts,tsx}'],
  theme: {
    extend: {
      colors: {
        sentinel: {
          bg: '#060b18',
          navy: '#0b1224',
          surface: '#0f172a',
          surfaceHover: '#162038',
          border: '#1e293b',
          blue: '#3b82f6',
          purple: '#8b5cf6',
          accent: '#6366f1',
          danger: '#ef4444',
          warning: '#f59e0b',
          success: '#10b981',
        },
      },
    },
  },
  plugins: [],
};
