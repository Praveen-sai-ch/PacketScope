/** @type {import('tailwindcss').Config} */
export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      colors: {
        proto: {
          tcp: "#3b82f6",
          udp: "#10b981",
          dns: "#8b5cf6",
          http: "#f59e0b",
          tls: "#06b6d4",
          icmp: "#ec4899",
          arp: "#eab308",
          other: "#64748b",
        },
      },
      fontFamily: {
        mono: [
          "JetBrains Mono",
          "Fira Code",
          "Cascadia Code",
          "Consolas",
          "ui-monospace",
          "monospace",
        ],
      },
    },
  },
  plugins: [],
};
