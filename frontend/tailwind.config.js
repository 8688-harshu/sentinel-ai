/** @type {import('tailwindcss').Config} */
export default {
    content: [
        "./index.html",
        "./src/**/*.{js,ts,jsx,tsx}",
    ],
    theme: {
        extend: {
            colors: {
                'sentinel-dark': '#0f172a',
                'sentinel-card': '#1e293b',
                'sentinel-text': '#94a3b8',
                'sentinel-accent': '#38bdf8',
                'sentinel-critical': '#ef4444',
                'sentinel-safe': '#22c55e',
            },
            fontFamily: {
                mono: ['Fira Code', 'monospace'],
            },
        },
    },
    plugins: [],
}
