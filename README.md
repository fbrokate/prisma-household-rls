> i built this for mambo a personal passion project that went a lot further than planned. the project is complete and these pieces deserve to live on. take it use it make it yours.
>
> federico

# prisma-household-rls

Per-tenant isolation for a Prisma + Postgres application, enforced by the database. Every table
is classified in a registry that the compiler forces to be complete; the policies are generated
from it; a client extension sets the tenant on every operation; a lint and a catalog census fail
when any of it stops being true.

This is a **reference implementation**: code to read, run, and copy into your own schema. It is
not a package to install blind. The tenant here is a *household*; yours may be an organisation or
a workspace.

```bash
docker compose up -d --wait
npm install
npx prisma migrate deploy
npm test
```

Needs Node 22.12 or newer and Docker. The database listens on `127.0.0.1:54329`; set
`RLS_PG_PORT` (for every command) to use another port. No `.env` is needed.

## The threat model

One application role. Many tenants in the same tables. An ORM, and several hundred places that
call it, written over months by several people. Sooner or later one of them forgets a `WHERE`:

```ts
await prisma.transaction.findMany({ where: { categoryId } }); // whose?
```

Nothing fails. The types check, the test (which staged one tenant) passes, and the page shows
somebody else's money. Review catches most of these, and "most" is not a security property.

What this defends against:

- **A query with no tenant filter**, model or raw SQL, read or write. It returns, updates or
  deletes only the tenant's own rows.
- **A write that names another tenant**: a `householdId` of B under A's session is refused.
- **A reference that crosses tenants.** Foreign keys are checked by the system, not by your
  policies: a row you own, whose FK names a row you cannot see, is *accepted* by Postgres. This
  is the hole most row-level-security setups leave open.
- **A table nobody protected.** A new model does not compile until somebody classifies it, and a
  hand-written table fails the census.
- **A query that runs with no tenant at all** (a worker, a webhook, a callback after the
  response). It sees nothing and can write nothing.

What it does not: a stolen session, SQL injection that sets the tenant setting itself (the
runtime role can call `set_config`, so this is isolation against *mistakes* and against injection
confined to data), or anyone holding the owner's credential.

## The design

### Roles

| Role | Used by | Can |
| --- | --- | --- |
| `app_owner` | migrations, scripts, test fixtures | own the tables, bypass row-level security |
| `app_user` | the application, always | read and write rows; owns nothing, no `BYPASSRLS`, no DDL |

`FORCE ROW LEVEL SECURITY` is on every table, and is easy to over-read: a superuser or
`BYPASSRLS` role ignores it. FORCE only removes the exemption of an owner that *cannot* bypass.
The guarantee comes from the application connecting as a role no exemption applies to, so the
runtime reads `APP_DATABASE_URL` only and never falls back to the owner's URL. On managed
Postgres, the owner usually needs an explicit `BYPASSRLS` grant for the definer functions below.

### Settings, set per operation

`src/db-scope.ts` is a Prisma client extension over `$allOperations`. Each operation runs as

```
BEGIN
SELECT set_config('app.current_household_id', $1, true), set_config('app.current_user_id', $2, true)
<the operation>
COMMIT
```

on one connection. The settings are **transaction-local**, so nothing survives to the next caller
of a pooled connection, and it works under a transaction-mode pooler. The household comes from an
`AsyncLocalStorage` frame, or else from a resolver you register at boot (session to household).

### Policies, generated from a registry

`src/rls-registry.ts` gives every model a class, and ends with

```ts
} satisfies Record<Prisma.ModelName, RlsEntry>;
```

so an unclassified model is a type error. `scripts/rls-generate-sql.ts` turns it into SQL:

| Class | Example here | Policy |
| --- | --- | --- |
| `household-root` | `Household` | `visible(id)` |
| `household` | `Account`, `Category`, `Goal`, `HouseholdKey` | `visible("householdId")` |
| `household-child` | `Transaction`, `TransactionSplit` | the same: `householdId` is denormalised, and a composite FK `(accountId, householdId)` makes disagreeing with the parent impossible |
| `global` | `Currency` | everyone reads; no policy admits a write |
| `deny-all` | `PasswordResetToken` | nobody; reached only through a definer |
| `custom` | `User`, `AuditLog` | written out, with a justification |

References that cannot be composite FKs (a nullable one with `ON DELETE SET NULL` cannot share a
non-null `householdId`) are listed as `sameHousehold` and enforced by one generic constraint
trigger, `app_rls.assert_same_household`.

### Guards, in order of when they bite

1. **`tsc`**: an unclassified model does not compile (`tests/registry-types.test.ts`).
2. **`npm run rls:lint`**: each classification is *true* of the schema. Non-null household, an
   index that leads with it, composite relations, every cross-reference accounted for, and every
   scoped row reached by the erasure cascade. `tests/fixtures/broken/` is a schema with one
   unclassified model; a test runs the lint on it and asserts it goes red.
3. **ESLint** (`eslint/rls-bans.mjs`): no bare `$transaction`, no second `PrismaClient`, no
   owner URL, no un-extended client.
4. **`npm run rls:check`** and **`npm run migrations:manifest`**: the checked-in SQL is the
   generator's output, and no applied migration's bytes have changed.
5. **The catalog census** (`tests/rls-catalog.db.test.ts`): the live database. Every table is
   registered, enabled, forced, and carries exactly its canonical policies; every privilege that
   should be gone is gone; every definer is on the allowlist.
6. **The isolation suite** (`tests/rls-isolation.db.test.ts`): generated over the registry. Two
   households, one row of every model each, built from the schema itself. A model whose fixture
   cannot be built *fails*: there is no skip.

### Transactions

```ts
import { scopedTransaction, scopedBatch, afterThisCommit } from "./src/db-scope";

await scopedTransaction(async (tx) => {
  const account = await tx.account.create({ data: { name: "Joint", currencyCode: "USD" } }); // householdId defaults to the scope's
  await tx.transaction.create({ data: { accountId: account.id, date, amount } });
  afterThisCommit(tx, "notify", householdId, () => queue.send("account-created"));
});
```

- A raw interactive `$transaction` never sets the settings: it runs unscoped, is reported, and
  throws in tests. Only the transaction `scopedTransaction` itself opened is sanctioned.
- The array form cannot be scoped at all, so the extension throws. `scopedBatch([(tx) => ...])`
  replaces it.
- Nested calls join the open transaction. A *different* household inside one is refused.
- Using the global client inside the callback takes a second connection and can deadlock the
  pool. It is logged, and an error in tests. The suite proves the deadlock and how it resolves.
- `afterThisCommit` runs work after the outermost commit, and drops it on rollback.

### Work that outlives a request

A stream, an after-response callback, a detached promise: by the time it queries, the request is
gone. Capture the scope while it is live and replay it.

```ts
const scope = await captureScope();
void withCapturedScope(scope, () => writeSummary());

export const scopedAfter = bindScopedAfter(after); // wrap your framework's primitive once
```

Workers and webhooks state theirs: `runAsHousehold({ householdId, userId: null, source: "job" }, fn)`.
A sweep lists households through a definer that returns ids and nothing else, then enters each.

### The single unscoped door

```ts
await runUnscoped("currency-sync", () => prisma.currency.findMany());
```

The reason is one of a closed list, and each names the exact models it may touch. Anything else,
including raw SQL, throws. A household table can never be on a list.

What genuinely needs to see across tenants (login before a household is known, a password reset,
shared rates, erasure) is a `SECURITY DEFINER` function in `app_private`: pinned `search_path`,
named columns, revoked from `PUBLIC`, and called through `callDefiner`, whose allowlist the census
checks against the database by name and arity. There is no bypassing client in application code.

## What migrations taught us

**Policies live in migrations, so they are history.** A policy file that has been applied
anywhere cannot be regenerated, only reproduced. `prisma migrate deploy` does not object to an
edited migration: where this ran, a database holding the old checksum applied a rewritten branch
with exit code 0 and reported itself up to date. So:

- `prisma/applied-migrations.json` pins the sha256 of every migration file, and only grows.
- **Adding a model** puts its policy block, its triggers and its revokes in *its own* migration
  (`20260201000000_add_goal`), and names that migration in the generator's later-migration maps.
  `npm run rls:generate -- --model Goal` prints the text to paste; a test proves it is verbatim.
- **Dropping a model** leaves the old file alone (`20260301000000_drop_tag`). Its frozen entry
  stays in the generator so the applied file can still be reproduced.
- **A model's pins move with it.** The registry entry, the maps, the manifest, the definer
  allowlist and any count a test pins change in the same commit as the migration. Write down
  which, or every branch discovers them one red build at a time.

**Order matters, and each step here is a separate migration for a reason:**

1. `init`, with `app_rls.hh()` first: the tables' column defaults name it.
2. `rls_foundation`: helpers in *transitional* mode, schemas, grants and default privileges.
3. `rls_policies`: a scoped request is isolated from here on; an unscoped one still works.
4. `same_household_triggers`.
5. `app_private_functions`: the privileged paths.
6. `credential_revoke`: only now can the runtime role lose the columns those functions read.
   Revoking a column breaks every default read of that table, so `src/prisma.ts` omits them first.
7. `rls_strict`: **the flip**, one function body.

**The flip is the part worth copying.** Every policy says `app_rls.visible("householdId")`, and
the text never varies by mode. In transitional mode `visible()` also admits a session with *no*
household, so you can turn policies on in production, log every `rls.unscoped_query`, move each
straggler onto a scope or a definer, and then replace `mode()`. The migration asserts itself in
the same transaction, and its rollback is written in its header. It stays `STABLE`: the planner
inlines it either way, and an `IMMUTABLE` body can outlive its replacement in a cached plan.

**Two traps.** A `CHECK` that couples an FK to another column will refuse a careless isolation
probe, and the test will credit row-level security (`FK_COMPANIONS`). And Prisma's query promises
are lazy: returning one from an `AsyncLocalStorage` frame without awaiting it inside runs the
query *outside* the frame.

## Adopting it in another schema

1. Rename the tenant, if it is not a household: `householdId`, `Household`, and the two setting
   names `app.current_household_id` / `app.current_user_id`.
2. Create the restricted role (`docker/postgres-init/01-app-role.sql`) and point the application
   at it. Do this first. Nothing else matters if the app connects as the owner.
3. Copy `src/db-scope.ts`, `src/prisma.ts`, `src/rls-registry.ts`, and fill the registry in until
   `tsc` is quiet. Copy `scripts/` and work through `npm run rls:lint`: it will ask for
   `householdId` on child tables, composite relations and indexes. Those are ordinary migrations;
   `pendingDenormalisation` and `pendingIndex` let you stage them, and fail once they are stale.
4. Register the request resolver at boot. It must go through `callDefinerUnscoped` (see
   `sessionScope`): a resolver that queries through the scoped client calls itself.
5. Generate the policies and deploy them **transitional**. Watch `rls.unscoped_query` in your logs
   and move each one. Add the ESLint bans.
6. Run your database tests with `RLS_STRICT_TEST=1`, where an unscoped operation throws, and fail
   tests on the *logged* event too: a throw inside a `.catch(() => null)` is invisible.
7. Flip to strict when the log is quiet.
8. Raise your pool size. Each operation now holds a connection for four round trips instead of
   one; inside a `scopedTransaction` you pay once. Batch hot paths into one.

In CI, against a fresh Postgres 16:

```yaml
services:
  postgres:
    image: postgres:16-alpine
    env: { POSTGRES_USER: app_owner, POSTGRES_PASSWORD: owner_local_only, POSTGRES_DB: household_rls }
    ports: ["54329:5432"]
steps:
  - uses: actions/checkout@v4
  - uses: actions/setup-node@v4
    with: { node-version: 22 }
  - run: psql "$DATABASE_URL" -f docker/postgres-init/01-app-role.sql
    env: { DATABASE_URL: "postgresql://app_owner:owner_local_only@localhost:54329/household_rls" }
  - run: npm ci && npx prisma migrate deploy && npm test
```

**Upgrading Prisma.** The extension relies on one undocumented value, the per-operation
transaction flag in `__internalParams`. A test pins it, so an upgrade that moves it fails loudly.
This release is pinned to Prisma 7.10. It ran on 7.3, where the transaction's id was also a symbol
on the client; 7.10 removed it, and the id is now learned from the first statement of each
transaction.

## The example schema

| Model | Why it is here |
| --- | --- |
| `Household` | the tenant |
| `User` | nullable `SET NULL` household; secret columns the runtime role cannot read |
| `PasswordResetToken` | deny-all, with a `householdId` only for the cascade |
| `Account` | owned by a household; `ownerUserId` is the nullable cross-cutting FK, under a `CHECK` |
| `Category` | a reference to itself |
| `Transaction`, `TransactionSplit` | child, and child of a child |
| `Goal` | added after the first policies shipped |
| `HouseholdKey` | the one exception to the erasure cascade, with its proof |
| `Currency` | the shared lookup table |
| `AuditLog` | append-only, outlives the household it describes |

## How it ran at Mambo

Every table in the application was in the registry: well over a hundred models, each with a class
and a reason. The lint and the census ran on every change, beside an isolation suite generated over
the same registry, all of it in strict mode against a real Postgres as the restricted role. The
policies went live in transitional mode, and the flip to strict was one function body once the
unscoped log was empty. Right-to-erasure rode the same structure: every household-owned
model cascades from its household, the lint enforced that the day a model was created, and once the
encryption keys were destroyed, deleting one row took the whole subtree with it. A digest of the
household's tables, taken before and after each page was viewed, held the last line: looking at a page
writes nothing (`tests/no-write-on-view.db.test.ts` is its seed).

## Left out

Product code, and what only made sense beside it: the read-retry for a saturated pool, the job
queue's own role and schema, the framework glue, and the encryption and messaging tables' policies.
The shapes are all here.

## Licence

MIT. See [LICENSE](LICENSE).
