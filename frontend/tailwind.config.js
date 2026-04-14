/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  darkMode: "class",
  theme: {
    extend: {
      colors: {
        navy:    { 950: "#020817", 900: "#0a1628", 800: "#0f172a", 700: "#1e293b" },
        cyan:    { 400: "#22d3ee", 500: "#06b6d4" },
        forensic:{ primary: "#22d3ee", dim: "#0e7490" },
        normal:  { primary: "#60a5fa", dim: "#1d4ed8" },
      },
      backgroundImage: {
        "hero-gradient":    "radial-gradient(ellipse at top, #0c1a2e 0%, #020817 70%)",
        "card-gradient":    "linear-gradient(135deg, #0f172a 0%, #1e293b 100%)",
        "forensic-gradient":"linear-gradient(135deg, #083344 0%, #0f172a 100%)",
        "normal-gradient":  "linear-gradient(135deg, #1e3a5f 0%, #0f172a 100%)",
      },
      animation: {
        "fade-in":    "fadeIn 0.5s ease-out",
        "slide-up":   "slideUp 0.4s ease-out",
        "slide-right":"slideRight 0.4s ease-out",
      },
      keyframes: {
        fadeIn:     { from: { opacity: 0 }, to: { opacity: 1 } },
        slideUp:    { from: { opacity: 0, transform: "translateY(20px)" }, to: { opacity: 1, transform: "translateY(0)" } },
        slideRight: { from: { opacity: 0, transform: "translateX(-20px)" }, to: { opacity: 1, transform: "translateX(0)" } },
      },
    },
  },
  plugins: [],
}
