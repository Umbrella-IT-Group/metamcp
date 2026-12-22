import { useRef, useState } from "react";

/**
 * A function whose identity never changes and which always runs what the
 * latest render passed in. useCallback cannot do both: its identity changes
 * with its dependencies. useConnection depends on it, because its effects list
 * `disconnect`: a new one on each render would run their cleanup, which
 * supersedes a connect in flight, and the page would reconnect without end.
 */
export function useStableCallback<F extends (...args: never[]) => unknown>(
  fn: F,
): F {
  // Written during render, so an effect of the same commit that calls it
  // already sees this render's values.
  const latest = useRef(fn);
  latest.current = fn;
  const [stable] = useState(
    () => ((...args: never[]) => latest.current(...args)) as F,
  );
  return stable;
}
