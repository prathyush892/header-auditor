import { defineConfig } from "vitest/config";

import { sourceResolve } from "../../vitest.shared.js";

export default defineConfig({
  ...sourceResolve,
  test: {
    include: ["test/**/*.test.ts"],
    environment: "node",
    testTimeout: 20_000,
  },
});
