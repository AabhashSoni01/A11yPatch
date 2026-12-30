import type { BrowserContext } from "playwright";
import {
  assertPublicUrl,
  isBlockedIp,
  defaultResolver,
  type Resolver,
} from "@a11ypatch/core";

export interface GuardState {
  // Security-relevant refusals. Non-empty: the whole scan is discarded as BLOCKED
  blocked: { url: string; reason: string }[];
  // Subresources whose hostname simply did not resolve. Aborted, but NOT a security event
  unresolved: string[];
}

// A dead tracker domain is normal on the real web and says nothing about an attack. Treating it
// as a block would discard a large share of scans for no safety benefit
const isDnsFailure = (reason: string) =>
  reason.startsWith("DNS resolution failed") ||
  reason.startsWith("hostname resolved to nothing");

export async function installSsrfGuard(
  context: BrowserContext,
  resolver: Resolver = defaultResolver,
): Promise<GuardState> {
  const state: GuardState = { blocked: [], unresolved: [] };

  // Layer 1: validate every request BEFORE it leaves the browser. Context-level, so it covers
  // every page and popup, and it runs for navigations, subresources and each redirect hop
  await context.route("**/*", async (route) => {
    const url = route.request().url();
    // data:/blob:/about: never touch the network.
    if (/^(data|blob|about):/i.test(url)) return route.continue();
    try {
      const check = await assertPublicUrl(url, resolver);
      if (!check.ok) {
        if (isDnsFailure(check.reason)) {
          state.unresolved.push(url);
          return await route.abort("namenotresolved");
        }
        state.blocked.push({ url, reason: check.reason });
        return await route.abort("blockedbyclient");
      }
      return await route.continue();
    } catch (e) {
      // An unexpected error means we can't vouch for the request. Fail closed.
      state.blocked.push({ url, reason: `guard error: ${String(e)}` });
      return route.abort("blockedbyclient").catch(() => {});
    }
  });

  // Layer 2 (detection only): which IP did the browser REALLY connect to? This catches DNS
  // rebinding, where Chromium's own lookup differed from ours. It detects, it does not prevent,
  // so a scan that trips it is discarded.
  context.on("response", async (response) => {
    try {
      const addr = await response.serverAddr();
      if (addr && isBlockedIp(addr.ipAddress)) {
        state.blocked.push({
          url: response.url(),
          reason: `connected to blocked address ${addr.ipAddress} (possible DNS rebinding)`,
        });
      }
    } catch {
      // response already disposed; nothing to inspect
    }
  });

  return state;
}
