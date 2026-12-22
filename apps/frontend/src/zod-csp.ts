/**
 * Zod tries `new Function` once to learn whether it may compile its parsers.
 * The pages' policy refuses that, and the browser reports the attempt although
 * zod catches it. `jitless` skips the try. main.tsx imports this before
 * anything that builds a schema.
 */
import { z } from "zod";

z.config({ jitless: true });
