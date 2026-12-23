/**
 * pii-redact for pi: personal data is masked in every request, and put back on
 * your screen and in the arguments of local tools.
 *
 * One `piiredact serve` process per pi session does the work. If it cannot
 * answer, the request is stopped: pi would otherwise send the original.
 */
import { spawn, type ChildProcess } from "node:child_process";
import { createInterface } from "node:readline";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";

const COMMAND = process.env.PII_REDACT_COMMAND ?? "piiredact";
const TOKEN = /\[[A-Z][A-Z_]*_\d+\]/g;
const TIMEOUT_MS = 60_000;

type Answer = Record<string, any>;
type Waiting = { resolve: (answer: Answer) => void; reject: (error: Error) => void };

export default function (pi: ExtensionAPI) {
  const values = new Map<string, string>();
  let child: ChildProcess | undefined;
  let waiting: Waiting[] = [];

  function stop(process: ChildProcess | undefined, why: string) {
    if (!process || process !== child) return;
    child = undefined;
    const lost = waiting;
    waiting = [];
    for (const one of lost) one.reject(new Error(why));
    process.kill();
  }

  function start(): ChildProcess {
    const started = spawn(COMMAND, ["serve"], { stdio: ["pipe", "pipe", "ignore"] });
    child = started;
    started.on("error", () => stop(started, `\`${COMMAND}\` could not be started`));
    started.on("exit", () => stop(started, `\`${COMMAND} serve\` ended`));
    started.stdin!.on("error", () => stop(started, `\`${COMMAND} serve\` ended`));
    createInterface({ input: started.stdout! }).on("line", (line) => {
      if (started !== child) return;
      const one = waiting.shift();
      try {
        const answer = JSON.parse(line);
        if (answer.ok) one?.resolve(answer);
        else one?.reject(new Error(String(answer.error)));
      } catch {
        one?.reject(new Error("unreadable answer"));
      }
    });
    return started;
  }

  function askOnce(request: Answer): Promise<Answer> {
    return new Promise((resolve, reject) => {
      const process = child ?? start();
      const timer = setTimeout(() => stop(process, "no answer in time"), TIMEOUT_MS);
      const done = <T>(next: (value: T) => void) => (value: T) => (clearTimeout(timer), next(value));
      waiting.push({ resolve: done(resolve), reject: done(reject) });
      process.stdin!.write(JSON.stringify(request) + "\n");
    });
  }

  /** A second try, with a new process, before giving up. */
  const ask = (request: Answer) => askOnce(request).catch(() => askOnce(request));

  const session = (ctx: ExtensionContext) => ctx.sessionManager.getSessionId();
  const restore = (text: string) => text.replace(TOKEN, (token) => values.get(token) ?? token);

  function tell(ctx: ExtensionContext, message: string) {
    if (ctx.hasUI) ctx.ui.notify(message, "warning");
    else console.error(message);
  }

  pi.on("session_start", (_event, ctx) => {
    ask({ op: "status" }).catch((error) =>
      tell(ctx, `pii-redact is not running (${error.message}): requests will be stopped.`));
  });

  pi.on("before_provider_request", async (event, ctx) => {
    try {
      const answer = await ask({
        op: "redact_request", request: event.payload, session: session(ctx), values: true });
      for (const [token, value] of Object.entries(answer.values)) values.set(token, value as string);
      return answer.count ? answer.request : undefined;
    } catch (error) {
      tell(ctx, `pii-redact could not check this request (${(error as Error).message}), so it was not sent.`);
      ctx.abort();
      return {};
    }
  });

  // Summaries are requests of their own, which `before_provider_request` never
  // sees: pi writes them from the messages it lists in these two events.
  async function masked<T>(ctx: ExtensionContext, messages: T): Promise<T> {
    const answer = await ask({ op: "redact_request", request: { messages }, session: session(ctx) });
    return answer.request.messages;
  }

  pi.on("session_before_compact", async (event, ctx) => {
    const plan = event.preparation;
    try {
      plan.messagesToSummarize = await masked(ctx, plan.messagesToSummarize);
      plan.turnPrefixMessages = await masked(ctx, plan.turnPrefixMessages);
      if (plan.previousSummary) [plan.previousSummary] = await masked(ctx, [plan.previousSummary]);
    } catch (error) {
      tell(ctx, `pii-redact could not check this summary (${(error as Error).message}), so it was not made.`);
      return { cancel: true };
    }
  });

  pi.on("session_before_tree", async (event, ctx) => {
    const { entriesToSummarize: entries, userWantsSummary } = event.preparation;
    if (!userWantsSummary) return;
    try {
      const safe = await masked(ctx, entries);
      // In place: pi reads this very list. The session keeps its own entries.
      entries.splice(0, entries.length, ...safe.map((entry, index) => {
        const { id, parentId, timestamp } = entries[index];
        return { ...entry, id, parentId, timestamp };
      }));
    } catch (error) {
      tell(ctx, `pii-redact could not check this summary (${(error as Error).message}), so it was not made.`);
      return { cancel: true };
    }
  });

  pi.on("tool_call", async (event, ctx) => {
    try {
      const call = await ask({
        op: "call", tool: event.toolName, args: event.input, session: session(ctx), cwd: ctx.cwd });
      if (call.decision === "deny") return { block: true, reason: call.reason };
      if (call.decision === "ask") {
        if (!ctx.hasUI) tell(ctx, call.reason);
        else if (!(await ctx.ui.confirm("Send this file?", call.reason)))
          return { block: true, reason: "The user refused to send this file." };
      }
      if (call.changed) Object.assign(event.input, call.args);
    } catch (error) {
      tell(ctx, `pii-redact could not check this tool call (${(error as Error).message}), so it was blocked.`);
      return { block: true, reason: "pii-redact could not check this tool call, so it was blocked." };
    }
  });

  // The screen only: the session file and the model keep the tokens.
  pi.registerMarkdownTransformer(restore);

  // Without a screen, the final answer is what the caller reads.
  pi.on("message_end", (event, ctx) => {
    const message = event.message;
    if (ctx.mode === "tui" || message.role !== "assistant") return;
    if (message.content.some((block) => block.type === "toolCall")) return;
    const content = message.content.map((block) =>
      block.type === "text" ? { ...block, text: restore(block.text) } : block);
    return { message: { ...message, content } };
  });

  pi.on("session_shutdown", () => stop(child, "pi is closing"));
}
