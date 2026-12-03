/**
 * Per-file setup. Routes every warning into the event tally, and fails any test during which an
 * unexpected `rls.unscoped_query` / `rls.global_client_in_tx` fired, including one whose
 * strict-mode throw was swallowed.
 */
import { afterAll, afterEach } from "vitest";

import { setLogSink } from "../../src/logger";
import { drainUnexpectedRlsEvents, formatRlsEvents, recordRlsWarn } from "./event-tally";

setLogSink((level, obj) => {
  if (level === "warn") recordRlsWarn(obj);
});

function assertNoUnexpectedRlsEvents(): void {
  const events = drainUnexpectedRlsEvents();
  if (events.length > 0) {
    throw new Error(
      `[rls-lane] ${events.length} unexpected RLS event(s) during this test: every op must run under a ` +
        "household scope, and on `tx` inside a scopedTransaction:\n" +
        formatRlsEvents(events),
    );
  }
}

afterEach(assertNoUnexpectedRlsEvents);
// Teardown is held to the same bar.
afterAll(assertNoUnexpectedRlsEvents);
