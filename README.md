# A11yPatch

An accessibility auditor that checks its own fixes.

A11yPatch scans public web pages for accessibility violations with [axe-core](https://github.com/dequelabs/axe-core) and Playwright. The goal is for an LLM to propose small DOM patches, apply each one in headless Chromium, and re-run the audit to confirm the violation is really gone. A fix only counts if the same independent tool that found the problem stops reporting it.

> **Status: in progress.** The scanner, database and request-level security guard work today. The LLM fixer, the verification loop, the job queue and the dashboard are not built yet. See [Status](#status).

```
URL → crawl + axe audit → violations → LLM proposes patch (validated JSON)
    → patch applied to the live DOM → re-audit + regression checks → stored result → dashboard
```

## Status

| Area                                                                          | State                                           |
| ----------------------------------------------------------------------------- | ----------------------------------------------- |
| Scan one URL with Playwright + axe-core, store violations in PostgreSQL       | Working                                         |
| One database row per violating element, re-runs update instead of duplicating | Working                                         |
| SSRF guard: URL/IP validation and a check on every request the browser makes  | Working (URL/IP logic covered by 37 unit tests) |
| Redirect-to-internal-address test with a real browser                         | Planned                                         |
| BullMQ queue and workers, `robots.txt` handling, rate limiting                | Planned                                         |
| Owner-only "audit a URL" API with token auth                                  | Planned                                         |
| Patch schema, patch applier, re-audit and regression checks                   | Planned                                         |
| LLM fixer with schema-validated output and a daily request/token cap          | Planned                                         |
| Evaluation against a rule-based baseline, with human-reviewed samples         | Planned                                         |
| Read-only dashboard for stored results                                        | Planned                                         |

A sanity check, not an evaluation result: scanning W3C's deliberately inaccessible demo page (`https://www.w3.org/WAI/demos/bad/before/home.html`) stored 44 violating elements, 43 of them in the rules this project intends to fix (`image-alt`, `link-name`, `color-contrast`, `html-has-lang`).

## How it works

1. **Scan.** A headless Chromium page is loaded with a fixed viewport and an identifiable User-Agent. axe-core runs on the rendered page, limited to WCAG-tagged rules (`wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa`) so best-practice hints are not counted as violations. The rendered HTML is saved as a snapshot.
2. **Store.** Each violating element becomes one row, because a patch targets one element. Every row has an `inScope` flag, so results can say "N violations in total, M in the rules we attempt".
3. **Fix (planned).** An LLM receives the element and its surrounding context and must answer with JSON operations from a small allowlist (for example `set_attribute` on `alt` or `aria-label`). Anything outside the allowlist is rejected.
4. **Verify (planned).** The operations are applied to the live page, axe runs again, and the patch counts as a success only if the original violation is gone and no new one appears.

## Design decisions

- **Patches are DOM operations, not source edits.** I don't have the source of other people's websites. A patch shows that a fix _would_ work. A real fix still has to go into the site's own code.
- **The metric can be gamed, so there will be two measurements.** axe accepts `alt=""` and `aria-label="button"`. The plan is to report the axe-verified fix rate together with a human-judged quality rate on a random sample.
- **Page text is untrusted input.** Website content will go into the prompt, so the operation allowlist limits what a hostile page could make the model do.
- **One row per violating node.** This makes counts higher than axe's headline "rules violated" number, so the definition is stated wherever numbers are reported.
- **Idempotent scans.** A unique key on `(runId, pageUrl)`, an upsert for the scan, and a transaction that replaces its violations mean a retry converges to the same state.

## Security

A11yPatch drives a real browser, so the URL it is given, and every request that page makes, must not reach internal systems.

- **URL check before any browser starts.** Only `http` and `https`, ports 80 and 443 only, no credentials in the URL. The hostname is resolved, and the URL is rejected if _any_ resolved address is private, loopback, link-local (including the cloud metadata address), carrier-grade NAT, multicast, reserved, or a tunnelling prefix. Odd encodings (decimal, hex, short IPv4 forms, IPv4-mapped IPv6, NAT64, 6to4) are normalized or unwrapped first. Anything that cannot be parsed is blocked.
- **Request guard in the browser.** Every request the page makes goes through the same check before it leaves the browser. Service workers are blocked so they cannot answer requests on their own.
- **Fails closed.** A scan that triggers a security-relevant block is discarded, not partially kept.
- **Auth (planned).** The audit endpoint will be owner-only with server-side token auth, and a daily request and token cap will sit in the LLM wrapper.

Known limits: DNS rebinding is detected (by checking the IP the browser actually connected to) and not prevented. WebSocket and other non-HTTP traffic is not covered by request interception. Running the worker on a network that cannot reach the database would close both gaps. No guard is perfect.

## Scope and limits

Out of scope: source-code patches or pull requests, pages behind a login, deep crawling of single-page apps, and full WCAG coverage. axe-core catches only a subset of accessibility problems, and much of accessibility needs manual testing. This project makes no "compliant" or "certified" claim about any page.

Planned deployment: only a read-only dashboard of stored results. Scans, fixes and the evaluation run locally, and there will be no public audit endpoint.

## Stack

TypeScript, Node.js, Playwright, axe-core, PostgreSQL, Prisma, Docker Compose, Vitest, pnpm workspaces. Planned: BullMQ and Redis, Zod, Next.js, an LLM provider behind a provider-agnostic wrapper.
