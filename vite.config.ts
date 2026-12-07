import { defineConfig } from "vite-plus";

const generated = [".wrangler/**", "src/worker/worker-configuration.d.ts"];

export default defineConfig({
  lint: {
    ignorePatterns: generated,
    options: { typeAware: true, typeCheck: true },
  },
  fmt: {
    ignorePatterns: generated,
  },
  test: {
    include: ["src/**/*.test.ts"],
  },
});
