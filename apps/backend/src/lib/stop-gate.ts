import type express from "express";

/**
 * How long a stop waits for answers after the tool server connections are
 * closed. Closing them ends every running call with an error, so this only has
 * to cover writing those out. Docker kills the container 10 s after the stop.
 */
const LAST_ANSWERS_MS = 2_000;

/**
 * Lets the gateway stop without leaving a caller waiting. A tool call is
 * answered on a stream whose status is sent as soon as the call arrives, and
 * an MCP client whose stream ends without an answer waits for its own time
 * limit. So once a stop has begun nothing new is taken, and the process ends
 * after the requests already taken have been answered.
 */
export class StopGate {
  private stopping = false;
  private allAnswered: (() => void) | undefined;
  private readonly unanswered = new Set<express.Response>();

  readonly middleware: express.RequestHandler = (req, res, next) => {
    if (this.stopping) {
      res.status(503).set({ Connection: "close", "Retry-After": "5" }).json({
        error: "restarting",
        message:
          "The gateway is restarting. This request was not run; try again in a few seconds.",
      });
      return;
    }
    // A GET runs nothing, and a listening stream has no last answer.
    if (req.method !== "GET") {
      this.unanswered.add(res);
      res.once("close", () => {
        this.unanswered.delete(res);
        if (this.unanswered.size === 0) this.allAnswered?.();
      });
    }
    next();
  };

  /** From now on every new request is refused. */
  close(): void {
    this.stopping = true;
  }

  /** Waits until every request taken has been answered, for a short time. */
  async answered(limitMs = LAST_ANSWERS_MS): Promise<void> {
    if (this.unanswered.size === 0) return;
    await new Promise<void>((resolve) => {
      this.allAnswered = resolve;
      setTimeout(resolve, limitMs);
    });
  }
}
