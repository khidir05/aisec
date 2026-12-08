import type { Config } from "tailwindcss";

const config: Config = {
  darkMode: "class",
  content: ["./src/**/*.{js,ts,jsx,tsx,mdx}"],
  theme: {
    extend: {
      colors: {
        accent: {
          DEFAULT: "#B91C1C",
          hover: "#991B1B",
          subtle: "#FEE2E2",
        },
      },
    },
  },
  plugins: [],
};

export default config;
