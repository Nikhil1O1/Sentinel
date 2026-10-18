/**
 * Coalesce bursts of calls into one run of `fn`, `wait` ms after the last call,
 * but never later than `maxWait` ms after the first: a steady stream of calls
 * would otherwise put the run off forever.
 */
export function coalesce(fn: () => void, wait: number, maxWait: number) {
  let timer: ReturnType<typeof setTimeout> | undefined;
  let first: number | undefined;
  const run = () => {
    first = undefined;
    fn();
  };
  return {
    schedule() {
      const now = Date.now();
      first ??= now;
      clearTimeout(timer);
      timer = setTimeout(run, Math.max(0, Math.min(wait, first + maxWait - now)));
    },
    cancel() {
      clearTimeout(timer);
      first = undefined;
    },
  };
}
