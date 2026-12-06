import { defineConfig } from "vitest/config";

import { sourceResolve } from "../../vitest.shared.js";

export default defineConfig({
  ...sourceResolve,
  test: {
    // test/ holds the Vitest suites; tests/ is the Playwright browser spec.
    include: ["test/**/*.test.ts"],
    environment: "node",
    testTimeout: 30_000,
  },
});
