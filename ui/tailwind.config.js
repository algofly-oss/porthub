const flowbite = require("flowbite/plugin");

// Keep Flowbite's form normalization and selected states. Focus appearance is
// owned by PortHub so focusing a field cannot replace its resting border.
const formBase = {
  ...flowbite,
  handler(api) {
    flowbite.handler({ ...api, addBase(rules) {
      const base = {};
      for (const [selector, declarations] of Object.entries(rules)) {
        if (selector.includes(":focus") && ("box-shadow" in declarations || "outline" in declarations)) continue;
        const { "&:focus": focus, ...rest } = declarations;
        base[selector] = rest;
      }
      api.addBase(base);
    } });
  },
};

/** @type {import('tailwindcss').Config} */
module.exports = {
  content: [
    "./app/**/*.{js,ts,jsx,tsx}",
    "./pages/**/*.{js,ts,jsx,tsx}",
    "./components/**/*.{js,ts,jsx,tsx}",

    // Or if using `src` directory:
    "./src/**/*.{js,mjs,ts,jsx,tsx}",
  ],
  darkMode: "class",
  theme: {
    extend: { colors: {
      zinc: { 950: "#09090b" }, amber: { 950: "#451a03" }, red: { 950: "#450a0a" },
      background: "hsl(var(--background) / <alpha-value>)", foreground: "hsl(var(--foreground) / <alpha-value>)",
      surface: "hsl(var(--surface) / <alpha-value>)",
      dialog: "hsl(var(--dialog) / <alpha-value>)", control: "hsl(var(--control) / <alpha-value>)",
      muted: "hsl(var(--muted) / <alpha-value>)", "muted-foreground": "hsl(var(--muted-foreground) / <alpha-value>)",
      border: "hsl(var(--border) / <alpha-value>)", input: "hsl(var(--input) / <alpha-value>)", accent: "hsl(var(--accent) / <alpha-value>)",
      primary: { DEFAULT: "#2563eb", hover: "#1d4ed8" },
    } },
  },
  plugins: [formBase],
};
