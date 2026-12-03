/**
 * Per-operation household scope for Postgres row-level security.
 *
 * Every Prisma operation, model ops AND raw ops, passes through one `$allOperations` query
 * extension. For each op it finds a scope:
 *
 *   1. the AsyncLocalStorage frame (`runAsHousehold`, `scopedTransaction`,
 *      `withCapturedScope`, `runUnscoped`), else
 *   2. the request resolver registered at bootstrap (session -> household), else
 *   3. none.
 *
 * With a scope, the op runs as
 *     base.$transaction([ SELECT set_config(hh, true), set_config(uid, true), <op> ])
 * so both settings are TRANSACTION-LOCAL on the SAME connection as the op. Nothing survives
 * COMMIT or ROLLBACK, which is what makes this safe on a pooled connection, and under a
 * transaction-mode pooler. A session-level `SET` is forbidden. Values are parameter-bound.
 *
 * Without a scope, the op runs bare and is reported as `rls.unscoped_query` (logged, and
 * THROWN when `RLS_STRICT_TEST=1`). Against the policies a bare op reads 0 rows and fails
 * WITH CHECK on write: fail-closed. The one sanctioned way to be unscoped is
 * `runUnscoped(reason, fn)`, which only reaches the tables its reason names.
 *
 * FINDINGS THIS CODE ENCODES
 *  (a) Process-global slots. A bundler can compile bootstrap code into a separate module
 *      graph from the request handlers, so the resolver AND the ALS store live on
 *      `globalThis[Symbol.for("household-rls.*")]`.
 *  (b) A framework's request APIs throw in an after-response callback, and detached work (a
 *      stream's `start()`, fire-and-forget) can outlive the request. The scope is captured
 *      while the request is live and replayed later: `captureScope` + `withCapturedScope`,
 *      `bindScopedAfter`. Neither replay asks the resolver.
 *  (c) "Am I in a transaction?" comes from Prisma's per-op transaction flag
 *      (`__internalParams.transaction`), and a transaction op is sanctioned only when its id
 *      is the id of the `scopedTransaction` that opened it. That id is LEARNED from the first
 *      statement `scopedTransaction` itself issues (the handshake), because the other place it
 *      could be read from moved: Prisma 7.3 also published it on the transaction client as a
 *      symbol, and by 7.10 that was gone. The flag is undocumented; `tests/db-scope.db.test.ts`
 *      PINS it, so an upgrade that moves it fails loudly instead of silently unscoping.
 *  (d) Array-form `$transaction([...])` cannot be scoped. The extension THROWS on it;
 *      `scopedBatch` is the replacement.
 *  (e) A global-client op inside a `scopedTransaction` callback runs as its own scoped op on
 *      a SECOND connection: not part of the outer transaction, and a deadlock when the pool
 *      is exhausted. Logged as `rls.global_client_in_tx`, THROWN under `RLS_STRICT_TEST=1`.
 *
 * LAYERING: this module does not import your auth code. The resolver is injected at
 * bootstrap, which keeps it free of a cycle through auth -> prisma -> here.
 */
import { AsyncLocalStorage } from "node:async_hooks";

import type { Prisma, PrismaClient } from "./generated/prisma/client";
import { logger } from "./logger";
import { RLS_REGISTRY, type RlsClass, type RlsModelName } from "./rls-registry";

// ── Types ───────────────────────────────────────────────────────────────────

export type DbScopeSource = "request" | "explicit" | "job" | "webhook";

export interface DbScope {
  householdId: string;
  userId: string | null;
  source: DbScopeSource;
}

/**
 * The closed list of reasons a code path may run WITHOUT a household. Adding a reason is a
 * reviewed decision, not a convenience, and so is KEEPING one: a reason nothing uses is an
 * open door left standing, so remove it.
 */
export const UNSCOPED_REASONS = [
  /** Currency reads from the rate sync. */
  "currency-sync",
  /** Login / password reset: before a household is in scope. */
  "auth-pre-household",
  /** Scheduled sweeps over infrastructure. */
  "job-sweep",
] as const;
export type UnscopedReason = (typeof UNSCOPED_REASONS)[number];

/**
 * The EXACT models each reason may touch. A model outside its reason's list THROWS, even one
 * whose class `runUnscoped` would otherwise accept: the reason names the code path, and the
 * list names that path's tables.
 */
export const UNSCOPED_REASON_MODELS = {
  "currency-sync": ["Currency"],
  /**
   * EMPTY by design: every table these paths touch is reached through a definer. The frame
   * stays because it marks the path as sanctioned; a DIRECT op inside it throws.
   */
  "auth-pre-household": [],
  /** EMPTY by design: sweeps reach their tables only through definers. Per-household work enters runAsHousehold. */
  "job-sweep": [],
} as const satisfies { readonly [R in UnscopedReason]: readonly RlsModelName[] };

const UNSCOPED_REASON_MODEL_SETS = Object.fromEntries(
  UNSCOPED_REASONS.map((r) => [r, new Set<string>(UNSCOPED_REASON_MODELS[r])]),
) as unknown as { readonly [R in UnscopedReason]: ReadonlySet<string> };

/**
 * The closed allowlist of `app_private` SECURITY DEFINER functions and their argument tuples.
 * Only these names can reach `callDefiner`; the catalog test pins the list, with arities,
 * against `pg_proc`.
 */
export interface DefinerSignatures {
  session_scope: [userId: string];
  auth_user_by_email: [email: string];
  auth_record_login_failure: [userId: string, maxAttempts: number, lockoutSeconds: number];
  password_reset_issue: [email: string, tokenHash: string, ttlSeconds: number];
  password_reset_consume: [tokenHash: string, newHash: string];
  currency_upsert: [code: string, name: string, usdRate: string];
  audit_log_insert: [id: string, action: string, metadata: string | null];
  households_for_sweep: [];
  anonymize_household_users: [householdId: string];
}
export type DefinerName = keyof DefinerSignatures;

/** Name -> arity, checked at runtime as well as by the type. */
export const DEFINER_FUNCTIONS: { readonly [N in DefinerName]: DefinerSignatures[N]["length"] } = Object.freeze({
  session_scope: 1,
  auth_user_by_email: 1,
  auth_record_login_failure: 3,
  password_reset_issue: 3,
  password_reset_consume: 2,
  currency_upsert: 3,
  audit_log_insert: 3,
  households_for_sweep: 0,
  anonymize_household_users: 1,
});

/** Classes `runUnscoped` may touch: not household data, or reached via a definer. */
const UNSCOPED_ALLOWED_CLASSES: ReadonlySet<RlsClass> = new Set<RlsClass>([
  "global",
  "infra-open",
  "deny-all",
  "custom",
]);

/** One act queued to run after the open transaction commits. */
interface AfterCommitAct {
  readonly name: string;
  readonly householdId: string;
  readonly run: () => Promise<void>;
}

/** Why an act was not queued. */
export type AfterCommitRefusal =
  | "no-open-transaction"
  | "another-transaction"
  | "transaction-settled"
  | "household-mismatch";

/**
 * The open `scopedTransaction` a frame belongs to. Shared by reference with every frame
 * nested inside it; `client` is cleared the moment the callback settles, so detached work
 * that inherited the frame falls back to per-op scope instead of hitting a closed transaction.
 */
interface TxRef {
  client: Prisma.TransactionClient | undefined;
  /** Prisma's id for this interactive transaction, learned in the handshake (finding c). */
  id: unknown;
  householdId: string | null;
  /** The scope the OUTERMOST transaction opened under. */
  scope: DbScope | null;
  /** Run after THIS (outermost) transaction commits; dropped on rollback. */
  afterCommit: AfterCommitAct[];
}

interface ScopeFrame {
  scope: DbScope | null;
  txRef?: TxRef;
  unscopedReason?: UnscopedReason;
  /** A single sanctioned raw statement. The frame wraps exactly one op, so the sanction cannot leak. */
  sanctioned?: { kind: "definer" | "health"; name: string };
  /** Set around exactly one statement: the first on a new transaction, whose id is adopted. */
  handshake?: boolean;
}

/**
 * A signed-in session whose user has NO household (erased, or orphaned). Treat the request as
 * signed out. An op that still runs under it is reported as `rls.no_household_session`, never
 * `rls.unscoped_query`: it is a user state, not a missing-scope bug.
 */
export interface NoHouseholdSession {
  readonly kind: "no-household";
  readonly userId: string;
}

export function isNoHouseholdSession(value: unknown): value is NoHouseholdSession {
  return (
    typeof value === "object" &&
    value !== null &&
    (value as { kind?: unknown }).kind === "no-household" &&
    typeof (value as { userId?: unknown }).userId === "string"
  );
}

export type RequestScopeResolver = () => Promise<DbScope | NoHouseholdSession | null>;

/** The path the extension took for one op. Exposed for the proof suite. */
export type ScopeDecision =
  | "scoped"
  | "in-scoped-tx"
  | "global-client-in-scoped-tx"
  | "unscoped"
  | "unscoped-sanctioned"
  | "raw-transaction-unscoped";

export class RlsUnscopedQueryError extends Error {
  constructor(model: string | undefined, operation: string, reason: string) {
    super(`rls.unscoped_query: ${model ?? "$raw"}.${operation} (${reason})`);
    this.name = "RlsUnscopedQueryError";
  }
}

export class RlsGlobalClientInTxError extends Error {
  constructor(model: string | undefined, operation: string) {
    super(
      `rls.global_client_in_tx: ${model ?? "$raw"}.${operation} used the global client inside an open ` +
        "scopedTransaction. Pass the callback's `tx`: a second connection can deadlock the pool.",
    );
    this.name = "RlsGlobalClientInTxError";
  }
}

export class RlsArrayTransactionError extends Error {
  constructor(model: string | undefined, operation: string) {
    super(
      `rls: array-form $transaction cannot be scoped (${model ?? "$raw"}.${operation}). ` +
        "Use scopedBatch([(tx) => ...]) or scopedTransaction(async (tx) => ...).",
    );
    this.name = "RlsArrayTransactionError";
  }
}

export class RlsScopeConflictError extends Error {
  constructor(outer: string | null, inner: string | null) {
    super(
      `rls: a transaction for household ${inner ?? "(none)"} cannot be opened inside ` +
        `an open transaction for household ${outer ?? "(none)"}`,
    );
    this.name = "RlsScopeConflictError";
  }
}

export class RlsUnscopedTargetError extends Error {
  constructor(reason: UnscopedReason, model: string | undefined, operation: string, cls?: string) {
    super(
      model
        ? `rls: runUnscoped("${reason}") may not touch ${model} (class ${cls ?? "unknown"}; ` +
            `allowed: ${UNSCOPED_REASON_MODELS[reason].join(", ") || "none"}): ${operation}`
        : `rls: runUnscoped("${reason}") may not run raw SQL (${operation}); its tables cannot be checked`,
    );
    this.name = "RlsUnscopedTargetError";
  }
}

export class RlsUnknownDefinerError extends Error {
  constructor(name: string, detail: string) {
    super(`rls: callDefiner("${name}") refused: ${detail}`);
    this.name = "RlsUnknownDefinerError";
  }
}

// ── Process-global slots (finding a) ────────────────────────────────────────

const STORE_KEY = Symbol.for("household-rls.scopeStore");
const RESOLVER_KEY = Symbol.for("household-rls.requestScopeResolver");
const INVALIDATOR_KEY = Symbol.for("household-rls.requestScopeInvalidator");

export type RequestScopeInvalidator = (userIds: readonly string[]) => void;

type GlobalSlots = {
  [STORE_KEY]?: AsyncLocalStorage<ScopeFrame>;
  [RESOLVER_KEY]?: RequestScopeResolver;
  [INVALIDATOR_KEY]?: RequestScopeInvalidator;
};
const slots = globalThis as unknown as GlobalSlots;

const scopeStore: AsyncLocalStorage<ScopeFrame> =
  slots[STORE_KEY] ?? (slots[STORE_KEY] = new AsyncLocalStorage<ScopeFrame>());

/**
 * Bootstrap injects the session -> household resolver. Two rules for writing one:
 *   - it must resolve through `callDefinerUnscoped` (see `sessionScope` in app-private.ts). A
 *     direct User read needs the very scope being resolved, and `callDefiner` asks
 *     `currentScope()`, which calls the resolver: a cache miss would recurse without end;
 *   - cache briefly (30 s where this ran), keyed by a HASH of the session credential.
 */
export function registerRequestScopeResolver(fn: RequestScopeResolver): void {
  slots[RESOLVER_KEY] = fn;
}

/** A membership change (an invite redeemed, an erasure) must not wait out the resolver's cache. */
export function registerRequestScopeInvalidator(fn: RequestScopeInvalidator): void {
  slots[INVALIDATOR_KEY] = fn;
}

/** Drop every cached request scope for these users (a no-op when none is registered). */
export function invalidateRequestScopeForUsers(userIds: readonly string[]): void {
  if (userIds.length === 0) return;
  try {
    slots[INVALIDATOR_KEY]?.(userIds);
  } catch (err) {
    logger.error({ event: "rls.resolver_invalidate_error", err: String(err) }, "rls: scope invalidation threw");
  }
}

/** Tests only: forget the registered resolver. */
export function clearRequestScopeResolverForTests(): void {
  delete slots[RESOLVER_KEY];
}

// ── Scope entry points ──────────────────────────────────────────────────────

/**
 * Enter a frame and AWAIT `fn` inside it. The await is load-bearing: a Prisma query is a LAZY
 * promise that executes on `.then`. `scopeStore.run(frame, fn)` alone would hand
 * `() => prisma.x.findMany()` back to the caller, whose `await`, and therefore the query,
 * would run OUTSIDE the frame.
 */
function enterFrame<T>(frame: ScopeFrame, fn: () => Promise<T>): Promise<T> {
  return scopeStore.run(frame, async () => await fn());
}

/**
 * Run `fn` with an explicit scope (workers, webhooks, registration, tests). An enclosing open
 * transaction stays visible, so a `scopedTransaction` for a DIFFERENT household inside it is
 * refused rather than silently split.
 */
export function runAsHousehold<T>(scope: DbScope, fn: () => Promise<T>): Promise<T> {
  const outer = scopeStore.getStore();
  return enterFrame({ scope, txRef: outer?.txRef }, fn);
}

/**
 * The ONE sanctioned way to run without a household. Every op inside must touch a model on
 * its reason's list that is also global / infra-open / deny-all / custom, checked per op. Any
 * other model THROWS, and so does raw SQL, whose tables cannot be checked.
 */
export function runUnscoped<T>(reason: UnscopedReason, fn: () => Promise<T>): Promise<T> {
  return enterFrame({ scope: null, unscopedReason: reason }, fn);
}

/**
 * The scope in effect here: the ALS frame, else the request resolver, else null. A resolver
 * failure is logged and treated as "no scope": the same fail-closed outcome as an anonymous
 * request.
 */
export async function currentScope(): Promise<DbScope | null> {
  return (await ambientScope()).scope;
}

async function ambientScope(): Promise<{ scope: DbScope | null; noHousehold?: NoHouseholdSession }> {
  const frame = scopeStore.getStore();
  if (frame) return { scope: frame.scope };
  const resolver = slots[RESOLVER_KEY];
  if (!resolver) return { scope: null };
  try {
    const resolved = await resolver();
    if (isNoHouseholdSession(resolved)) return { scope: null, noHousehold: resolved };
    return { scope: resolved };
  } catch (err) {
    logger.error({ event: "rls.resolver_error", err: String(err) }, "rls: request scope resolver threw");
    return { scope: null };
  }
}

/** Is a `scopedTransaction` open in this async context? */
export function inScopedTransaction(): boolean {
  return scopeStore.getStore()?.txRef?.client != null;
}

/** A scope captured while the request was live, for work that outlives it. */
export interface CapturedScope {
  readonly scope: DbScope | null;
}

/** Capture the current scope NOW, for detached work. Replay it with `withCapturedScope`. */
export async function captureScope(): Promise<CapturedScope> {
  return { scope: await currentScope() };
}

/**
 * Run detached work under a scope captured earlier. A fresh frame even when the captured
 * scope is null: detached work must not fall through to the resolver, whose request is gone.
 */
export function withCapturedScope<T>(captured: CapturedScope, fn: () => Promise<T>): Promise<T> {
  return enterFrame({ scope: captured.scope }, fn);
}

/**
 * Wrap your framework's "run after the response" primitive (Next.js `after`, a `waitUntil`)
 * so its callback keeps the request's scope. The scope is resolved NOW, while the request is
 * live, and replayed inside the callback. Ban the bare primitive in ESLint.
 *
 *   import { after } from "next/server";
 *   export const scopedAfter = bindScopedAfter(after);
 */
export function bindScopedAfter(
  schedule: (fn: () => Promise<void>) => void,
): (fn: () => Promise<void> | void) => void {
  return (fn) => {
    const pending = captureScope();
    schedule(async () => {
      const captured = await pending;
      await withCapturedScope(captured, async () => fn());
    });
  };
}

// ── Reporting ───────────────────────────────────────────────────────────────

function strictMode(): boolean {
  return process.env.RLS_STRICT_TEST === "1";
}

function reportUnscoped(model: string | undefined, operation: string, reason: string): void {
  logger.warn({ event: "rls.unscoped_query", model, operation, reason }, "rls: unscoped query");
  if (strictMode()) throw new RlsUnscopedQueryError(model, operation, reason);
}

function reportNoHouseholdSession(
  model: string | undefined,
  operation: string,
  session: NoHouseholdSession,
): void {
  logger.warn(
    { event: "rls.no_household_session", model, operation, userId: session.userId },
    "rls: query under a signed-in session with no household",
  );
}

/** Finding (e): logged always; THROWN under `RLS_STRICT_TEST=1`. */
function reportGlobalClientInTx(model: string | undefined, operation: string): void {
  logger.warn(
    { event: "rls.global_client_in_tx", model, operation },
    "rls: global prisma client used inside scopedTransaction; use tx",
  );
  if (strictMode()) throw new RlsGlobalClientInTxError(model, operation);
}

function assertUnscopedTarget(reason: UnscopedReason, model: string | undefined, operation: string): void {
  if (!model) throw new RlsUnscopedTargetError(reason, undefined, operation);
  const cls = RLS_REGISTRY[model as RlsModelName]?.class;
  // Two independent gates: the reason's own model list, and (defence in depth, should a list
  // ever be widened carelessly) the non-household class check.
  if (!UNSCOPED_REASON_MODEL_SETS[reason].has(model) || !cls || !UNSCOPED_ALLOWED_CLASSES.has(cls)) {
    throw new RlsUnscopedTargetError(reason, model, operation, cls);
  }
  logger.debug({ event: "rls.unscoped_sanctioned", reason, model, operation }, "rls: sanctioned unscoped op");
}

// ── The extension ───────────────────────────────────────────────────────────

export interface ScopedClientOptions {
  /** Proof-suite hook: called with the path taken for every intercepted op. */
  onDecision?: (d: { model?: string; operation: string; decision: ScopeDecision }) => void;
}

/**
 * The shape Prisma passes to `$allOperations`. `__internalParams` is not part of the public
 * type; its `transaction` is the per-op flag of finding (c): `{ kind: "itx", id }` on an
 * interactive transaction, `{ kind: "batch", ... }` on array-form, absent otherwise.
 */
interface AllOpsParams {
  model?: string;
  operation: string;
  args: unknown;
  query: (args: unknown) => Promise<unknown>;
  __internalParams?: { transaction?: { kind?: string; id?: unknown } };
}

export function prismaOpTransaction(params: unknown): { kind?: string; id?: unknown } | undefined {
  return (params as AllOpsParams).__internalParams?.transaction ?? undefined;
}

/**
 * Wrap `base` in the scope extension. `base` runs the per-op scoped batch, so the batch's own
 * ops never re-enter the extension.
 */
export function createScopedClient(base: PrismaClient, opts: ScopedClientOptions = {}) {
  return base.$extends({
    name: "rls-household-scope",
    query: {
      async $allOperations(params) {
        const { model, operation, args, query } = params as unknown as AllOpsParams;
        const opTx = prismaOpTransaction(params);
        const frame = scopeStore.getStore();
        const decide = (decision: ScopeDecision) => opts.onDecision?.({ model, operation, decision });

        // (d) Array-form on the scoped client: refuse, loudly.
        if (opTx?.kind === "batch") throw new RlsArrayTransactionError(model, operation);

        // The first statement on a transaction scopedTransaction just opened: adopt its id. The
        // frame wraps this one statement, so no other op can be adopted by accident.
        if (frame?.handshake && frame.txRef) {
          if (opTx?.kind !== "itx" || opTx.id === undefined) {
            throw new Error("rls: Prisma no longer reports a transaction id on its operations (db-scope.ts, finding c)");
          }
          frame.txRef.id = opTx.id;
          decide(frame.unscopedReason ? "unscoped-sanctioned" : "in-scoped-tx");
          return query(args);
        }

        if (frame?.unscopedReason) assertUnscopedTarget(frame.unscopedReason, model, operation);

        if (opTx?.kind === "itx") {
          // Sanctioned only when this op belongs to THE transaction the frame's
          // scopedTransaction opened (settings already applied on its connection).
          const ref = frame?.txRef;
          if (ref?.client && ref.id !== undefined && ref.id === opTx.id) {
            decide(frame?.unscopedReason ? "unscoped-sanctioned" : "in-scoped-tx");
            return query(args);
          }
          // Any other interactive transaction never set the settings.
          decide("raw-transaction-unscoped");
          reportUnscoped(model, operation, "raw-interactive-transaction");
          return query(args);
        }

        if (frame?.unscopedReason) {
          decide("unscoped-sanctioned");
          return query(args);
        }

        // A sanctioned raw statement with no household (a definer call before a household
        // exists, the health probe): run bare, never reported. With a household it takes the
        // ordinary scoped path below, so a definer that asserts the scope sees the setting.
        if (frame?.sanctioned && !frame.scope) {
          decide("unscoped-sanctioned");
          return query(args);
        }

        const ambient = frame ? { scope: frame.scope } : await ambientScope();
        const scope = ambient.scope;
        if (!scope) {
          decide("unscoped");
          if ("noHousehold" in ambient && ambient.noHousehold) {
            reportNoHouseholdSession(model, operation, ambient.noHousehold);
          } else {
            reportUnscoped(model, operation, "no-scope");
          }
          return query(args);
        }

        // (e) The global client used inside an open scopedTransaction.
        if (frame?.txRef?.client) {
          decide("global-client-in-scoped-tx");
          reportGlobalClientInTx(model, operation);
        } else {
          decide("scoped");
        }
        const [, result] = await base.$transaction([
          base.$executeRaw`SELECT set_config('app.current_household_id', ${scope.householdId}, true), set_config('app.current_user_id', ${scope.userId ?? ""}, true)`,
          query(args) as Prisma.PrismaPromise<unknown>,
        ]);
        return result;
      },
    },
  });
}

export type ScopedPrismaClient = ReturnType<typeof createScopedClient>;

// ── scopedTransaction ───────────────────────────────────────────────────────

/**
 * An explicit timeout for transactions over a long op list. Array-form `$transaction` had NO
 * interactive timeout; the interactive transactions that replace it default to Prisma's 5 s,
 * so large lists pass this explicitly.
 */
export const LARGE_TX_TIMEOUT_MS = 30_000;

export interface ScopedTransactionOptions {
  maxWait?: number;
  timeout?: number;
  isolationLevel?: Prisma.TransactionIsolationLevel;
}

/** Anything with an interactive `$transaction`: the runtime client, or a test client. */
type InteractiveTxClient = {
  $transaction<R>(
    fn: (tx: Prisma.TransactionClient) => Promise<R>,
    options?: ScopedTransactionOptions,
  ): Promise<R>;
};

/** Always issued, and always first: with no scope it sets both to '', which every policy reads as NULL. */
async function setScopeSettings(tx: Prisma.TransactionClient, scope: DbScope | null): Promise<void> {
  await tx.$executeRaw`SELECT set_config('app.current_household_id', ${scope?.householdId ?? ""}, true), set_config('app.current_user_id', ${scope?.userId ?? ""}, true)`;
}

/** Build a `scopedTransaction` bound to a client. The module-level one is bound to the runtime `prisma`. */
export function bindScopedTransaction(getClient: () => Promise<InteractiveTxClient> | InteractiveTxClient) {
  return async function scopedTransactionOn<T>(
    fn: (tx: Prisma.TransactionClient) => Promise<T>,
    options?: ScopedTransactionOptions,
  ): Promise<T> {
    const outer = scopeStore.getStore();

    // Nested inside an open transaction: join it when it is the same household (no second
    // BEGIN, no SAVEPOINT); refuse a different one.
    const open = outer?.txRef;
    if (open?.client) {
      const want = outer?.unscopedReason ? null : (outer?.scope?.householdId ?? null);
      if (want !== open.householdId) throw new RlsScopeConflictError(open.householdId, want);
      return await fn(open.client);
    }

    const unscopedReason = outer?.unscopedReason;
    const ambient: { scope: DbScope | null; noHousehold?: NoHouseholdSession } = unscopedReason
      ? { scope: null }
      : outer
        ? { scope: outer.scope }
        : await ambientScope();
    const scope = ambient.scope;
    if (!scope && !unscopedReason) {
      if (ambient.noHousehold) reportNoHouseholdSession(undefined, "$transaction", ambient.noHousehold);
      else reportUnscoped(undefined, "$transaction", "no-scope-tx");
    }

    const client = await getClient();
    const afterCommit: AfterCommitAct[] = [];
    const result = await client.$transaction(async (tx) => {
      const txRef: TxRef = {
        client: tx,
        id: undefined,
        householdId: scope?.householdId ?? null,
        scope,
        afterCommit,
      };
      return scopeStore.run({ scope, txRef, unscopedReason }, async () => {
        try {
          await enterFrame({ scope, txRef, unscopedReason, handshake: true }, () => setScopeSettings(tx, scope));
          return await fn(tx);
        } finally {
          txRef.client = undefined;
        }
      });
    }, options);
    // COMMITTED (a rollback threw above, and its queue is dropped with it). A nested
    // scopedTransaction joined this one, so its acts are here too.
    await runAfterCommit(afterCommit);
    return result;
  };
}

async function runAfterCommit(acts: readonly AfterCommitAct[]): Promise<void> {
  for (const act of acts) {
    try {
      await act.run();
    } catch (err) {
      // Never into the caller: its transaction committed and its answer stands.
      logger.warn(
        {
          event: "db.after_commit_failed",
          act: act.name,
          householdId: act.householdId,
          err: err instanceof Error ? err.name : "unknown",
        },
        "db: an after-commit act failed",
      );
    }
  }
}

/**
 * RUN THIS AFTER THE OPEN TRANSACTION COMMITS.
 *
 * A job woken INSIDE a transaction can start and read before the COMMIT, see the data as it
 * was, and never be woken again. The rules here close that window for every caller:
 *   - an act runs ONCE, after the OUTERMOST `scopedTransaction` commits; a rollback, a failed
 *     COMMIT or a callback that threw drops the queue;
 *   - the drain is AWAITED: the caller's call returns after its acts ran;
 *   - each act runs under the OUTERMOST transaction's scope and must name its household;
 *   - acts are keyed by (name, household): a bulk writer that stamps per row drains ONE act;
 *   - one act's failure is logged and never stops the next or reaches the caller.
 */
export function afterThisCommit(
  tx: Prisma.TransactionClient,
  name: string,
  householdId: string,
  run: () => Promise<void>,
): "queued" | "duplicate" | AfterCommitRefusal {
  const ref = scopeStore.getStore()?.txRef;
  if (ref == null) return "no-open-transaction";
  if (ref.client == null) return "transaction-settled";
  if (ref.client !== tx) return "another-transaction";
  if (ref.scope == null || ref.householdId !== householdId) return "household-mismatch";
  if (ref.afterCommit.some((a) => a.name === name && a.householdId === householdId)) return "duplicate";
  const captured: CapturedScope = { scope: ref.scope };
  ref.afterCommit.push({ name, householdId, run: () => withCapturedScope(captured, run) });
  return "queued";
}

/**
 * THE way to open a transaction in application code. Its connection carries the scope
 * settings, set once; ops on `tx` pass through the extension untouched.
 *
 * The runtime client is imported lazily: `prisma.ts` imports this module to build the
 * extension, so a static import back would be a cycle.
 */
export const scopedTransaction = bindScopedTransaction(async () => {
  const { prisma } = await import("./prisma");
  return prisma as unknown as InteractiveTxClient;
});

/** One step of a `scopedBatch`: an op built on the transaction client. */
export type ScopedBatchOp<R = unknown> = (tx: Prisma.TransactionClient) => Promise<R>;

/**
 * The replacement for array-form `$transaction([...])` (finding d). Runs `ops` IN ORDER, each
 * awaited before the next starts, inside ONE `scopedTransaction`, and returns their results
 * positionally: the array form's semantics minus the part that cannot be scoped. Each op is
 * built on `tx`; one pre-built on the global client would run OUTSIDE the transaction.
 */
export async function scopedBatch<const Ops extends readonly ScopedBatchOp[]>(
  ops: Ops,
  options?: ScopedTransactionOptions,
): Promise<{ -readonly [K in keyof Ops]: Awaited<ReturnType<Ops[K]>> }> {
  return scopedTransaction(async (tx) => {
    const results: unknown[] = [];
    for (const op of ops) results.push(await op(tx));
    return results as { -readonly [K in keyof Ops]: Awaited<ReturnType<Ops[K]>> };
  }, options);
}

// ── Sanctioned raw statements: definers and the health probe ────────────────

type RawClient = { $queryRawUnsafe<R = unknown>(query: string, ...values: unknown[]): Promise<R> };

async function runtimeRawClient(): Promise<RawClient> {
  const { prisma } = await import("./prisma");
  return prisma as unknown as RawClient;
}

/**
 * Call an `app_private` SECURITY DEFINER function: the only privileged path. `name` must be on
 * the closed `DEFINER_FUNCTIONS` list; arguments are parameter-bound. Inside an open
 * `scopedTransaction` it joins that transaction; otherwise it runs under the current scope, so
 * a definer that asserts the scope sees the setting.
 */
export function callDefiner<R = Record<string, unknown>, N extends DefinerName = DefinerName>(
  name: N,
  ...args: DefinerSignatures[N]
): Promise<R[]> {
  return callDefinerOn(runtimeRawClient, name, ...args);
}

/** `callDefiner` bound to a client: the proof suite's seam. */
export async function callDefinerOn<R = Record<string, unknown>, N extends DefinerName = DefinerName>(
  getClient: () => Promise<RawClient> | RawClient,
  name: N,
  ...args: DefinerSignatures[N]
): Promise<R[]> {
  const sql = definerSql(name, args);
  const outer = scopeStore.getStore();
  const scope = await currentScope();
  const openTx = outer?.txRef?.client;
  const client: RawClient = openTx ? (openTx as unknown as RawClient) : await getClient();
  logger.debug({ event: "rls.definer_call", name, scoped: Boolean(scope) }, "rls: definer call");
  return enterFrame({ scope, txRef: outer?.txRef, sanctioned: { kind: "definer", name } }, () =>
    client.$queryRawUnsafe<R[]>(sql, ...args),
  );
}

/**
 * The SCOPE-FREE definer path, for definers that never need a household: above all
 * `session_scope`, which the request resolver itself calls. It consults neither the scope nor
 * the resolver, so it cannot recurse into the resolver on a cache miss.
 */
export async function callDefinerUnscoped<R = Record<string, unknown>, N extends DefinerName = DefinerName>(
  name: N,
  ...args: DefinerSignatures[N]
): Promise<R[]> {
  const sql = definerSql(name, args);
  const outer = scopeStore.getStore();
  const openTx = outer?.txRef?.client;
  const client: RawClient = openTx ? (openTx as unknown as RawClient) : await runtimeRawClient();
  logger.debug({ event: "rls.definer_call", name, scoped: false }, "rls: definer call (scope-free)");
  return enterFrame({ scope: null, txRef: outer?.txRef, sanctioned: { kind: "definer", name } }, () =>
    client.$queryRawUnsafe<R[]>(sql, ...args),
  );
}

/** Check a definer call against the closed allowlist and build its statement. */
function definerSql(name: string, args: readonly unknown[]): string {
  if (!Object.prototype.hasOwnProperty.call(DEFINER_FUNCTIONS, name) || !/^[a-z_]+$/.test(name)) {
    throw new RlsUnknownDefinerError(String(name), "not on the app_private allowlist");
  }
  const arity = DEFINER_FUNCTIONS[name as DefinerName];
  if (args.length !== arity) {
    throw new RlsUnknownDefinerError(name, `expects ${arity} argument(s), got ${args.length}`);
  }
  const placeholders = args.map((_, i) => `$${i + 1}`).join(", ");
  return `SELECT * FROM app_private."${name}"(${placeholders})`;
}

/** The health endpoint's `SELECT 1`: the single sanctioned statement that needs no household. */
export function runHealthProbe(): Promise<void> {
  return runHealthProbeOn(runtimeRawClient);
}

/** `runHealthProbe` bound to a client: the proof suite's seam. */
export async function runHealthProbeOn(getClient: () => Promise<RawClient> | RawClient): Promise<void> {
  const client = await getClient();
  await enterFrame({ scope: null, sanctioned: { kind: "health", name: "select-1" } }, () =>
    client.$queryRawUnsafe("SELECT 1"),
  );
}
