import type { Config } from "tailwindcss";

const config: Config = {
  darkMode: "class",
  content: ["./src/**/*.{js,ts,jsx,tsx,mdx}"],
  theme: {
    extend: {
      colors: {
        accent: {
          DEFAULT: "#0F766E",
          hover: "#115E59",
          subtle: "#CCFBF1",
        },
      },
    },
  },
  plugins: [],
};

export default config;
