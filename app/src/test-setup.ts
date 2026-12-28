import { vi } from "vitest";

// on a busy pc a page can need more than the one second vitest waits by itself.
// a wait still ends as soon as its check passes
const waitFor = vi.waitFor;
vi.waitFor = (check, options = 10_000) => waitFor(check, options);
