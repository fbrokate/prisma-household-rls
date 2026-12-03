import { defineConfig } from "vitest/config";

import { applyLocalDefaults } from "./local-database.ts";

applyLocalDefaults();
// STRICT: an op with no household scope THROWS instead of logging. A lane that only logs can
// pass while every op in it would return nothing in production. (Where this ran, the lax lane
// had logged 4,730 unscoped queries and stayed green.)
process.env.RLS_STRICT_TEST ??= "1";
process.env.TZ = "UTC";

export default defineConfig({
  test: {
    // A focused test silently skips every other one.
    allowOnly: false,
    environment: "node",
    include: ["tests/**/*.test.ts"],
    globalSetup: ["./tests/helpers/global-setup.ts"],
    setupFiles: ["./tests/helpers/lane-setup.ts"],
    // The suites share one database.
    fileParallelism: false,
    testTimeout: 30_000,
    hookTimeout: 60_000,
  },
});
