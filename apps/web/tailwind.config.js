/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        obsidian: {
          950: '#070a10',
          900: '#0d111a',
          800: '#141a26',
          700: '#1f283a',
        },
      },
    },
  },
  plugins: [],
};
