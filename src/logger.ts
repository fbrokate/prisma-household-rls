/**
 * The smallest logger this code needs: an event object, then a message. Swap in pino or
 * whatever you use with `setLogSink`. Every RLS event carries a stable `event` name, and
 * those names are the contract: alerts and the test lane's tally both key on them.
 */
export type LogLevel = "debug" | "info" | "warn" | "error";
export type LogSink = (level: LogLevel, obj: Record<string, unknown>, msg: string) => void;

const defaultSink: LogSink = (level, obj, msg) => {
  if (level === "debug" || process.env.LOG_LEVEL === "silent") return;
  console[level](JSON.stringify({ level, ...obj, msg }));
};

let sink: LogSink = defaultSink;

export function setLogSink(next: LogSink | null): void {
  sink = next ?? defaultSink;
}

export const logger = {
  debug: (obj: Record<string, unknown>, msg: string) => sink("debug", obj, msg),
  info: (obj: Record<string, unknown>, msg: string) => sink("info", obj, msg),
  warn: (obj: Record<string, unknown>, msg: string) => sink("warn", obj, msg),
  error: (obj: Record<string, unknown>, msg: string) => sink("error", obj, msg),
};
