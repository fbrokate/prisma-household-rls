import "dotenv/config";
import { defineConfig } from "prisma/config";

import { applyLocalDefaults } from "./local-database.ts";

applyLocalDefaults();

export default defineConfig({
  schema: "prisma/schema.prisma",
  migrations: { path: "prisma/migrations" },
  // Migrations always run as the OWNER. The runtime role has no DDL and owns nothing.
  datasource: { url: process.env.DATABASE_URL },
});
