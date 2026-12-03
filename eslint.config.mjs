import parser from "@typescript-eslint/parser";

import { rlsBans } from "./eslint/rls-bans.mjs";

export default [
  { ignores: ["node_modules/**", "src/generated/**"] },
  { files: ["**/*.ts"], languageOptions: { parser } },
  // The extension ALSO refuses array-form at runtime and reports a raw transaction: this is the
  // early warning, not the only guard. Tests and scripts stage data as the owner on purpose.
  rlsBans({ files: ["src/**/*.ts"], ignores: ["src/prisma.ts", "src/db-scope.ts"] }),
];
