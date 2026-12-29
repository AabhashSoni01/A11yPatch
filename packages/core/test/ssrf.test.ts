import { describe, it, expect } from "vitest";
import { assertPublicUrl, isBlockedIp } from "../src/ssrf";

const resolvesTo =
  (...ips: string[]) =>
  async () =>
    ips.map((address) => ({ address, family: address.includes(":") ? 6 : 4 }));
const neverResolve = async () => {
  throw new Error("DNS must not be called for IP literals");
};
const PUBLIC = "93.184.216.34";

describe("section 12.2: URLs that must be rejected", () => {
  // Proves: each internal/loopback/private/metadata form is blocked WITHOUT touching DNS.
  it.each([
    "http://127.0.0.1",
    "http://[::1]",
    "http://0.0.0.0",
    "http://10.0.0.1",
    "http://192.168.1.1",
    "http://172.16.0.1",
    "http://169.254.169.254/",
    "http://169.254.169.254/latest/meta-data/",
    "http://2130706433", // decimal
    "http://0x7f000001", // hex 
    "http://127.1", // short form
    "http://[::ffff:127.0.0.1]", // IPv4-mapped IPv6 loopback
    "http://[::ffff:169.254.169.254]", // mapped metadata address
    "http://[fc00::1]",
    "http://[fe80::1]",
    "http://100.64.0.1", // carrier-grade NAT
  ])("IP literal: %s", async (u) => {
    expect((await assertPublicUrl(u, neverResolve)).ok).toBe(false);
  });

  // Proves: name-based shortcuts work even with a resolver that would say "public".
  it.each([
    "http://localhost",
    "http://localhost.",
    "http://foo.localhost",
    "http://printer.local",
  ])("local name: %s", async (u) =>
    expect((await assertPublicUrl(u, resolvesTo(PUBLIC))).ok).toBe(false),
  );

  // Proves: the scheme allowlist rejects everything that isn't http(s), and garbage input fails safely.
  it.each([
    "file:///etc/passwd",
    "ftp://example.com",
    "gopher://example.com",
    "javascript:alert(1)",
    "data:text/html,hi",
    "not a url",
    "",
  ])("scheme or syntax: %s", async (u) =>
    expect((await assertPublicUrl(u, resolvesTo(PUBLIC))).ok).toBe(false),
  );

  // Proves: DNS answers are judged, not just the hostname text.
  it("hostname that resolves to a private IP", async () => {
    expect(
      (await assertPublicUrl("http://evil.example", resolvesTo("10.0.0.5"))).ok,
    ).toBe(false);
  });

  // Proves: ONE bad record among several is enough to reject.
  it("hostname with mixed public + private answers", async () => {
    expect(
      (
        await assertPublicUrl(
          "http://evil.example",
          resolvesTo(PUBLIC, "127.0.0.1"),
        )
      ).ok,
    ).toBe(false);
  });

  // Proves: fail closed when DNS fails or returns nothing.
  it("DNS failure and empty answer", async () => {
    const boom = async () => {
      throw new Error("ENOTFOUND");
    };
    expect((await assertPublicUrl("http://nope.example", boom)).ok).toBe(false);
    expect(
      (await assertPublicUrl("http://nope.example", resolvesTo())).ok,
    ).toBe(false);
  });

  // Proves: credential and port tricks are refused.
  it("credentials and non-standard ports", async () => {
    expect(
      (await assertPublicUrl("http://example.com@10.0.0.1/", neverResolve)).ok,
    ).toBe(false);
    expect(
      (await assertPublicUrl("http://user:pw@example.com", resolvesTo(PUBLIC)))
        .ok,
    ).toBe(false);
    expect(
      (await assertPublicUrl("http://example.com:6379", resolvesTo(PUBLIC))).ok,
    ).toBe(false);
  });
});

describe("IP classification (range math)", () => {
  // Proves: the prefix math has no off-by-one at range edges.
  it("172.16.0.0/12 boundaries", () => {
    expect(isBlockedIp("172.15.255.255")).toBe(false);
    expect(isBlockedIp("172.16.0.0")).toBe(true);
    expect(isBlockedIp("172.31.255.255")).toBe(true);
    expect(isBlockedIp("172.32.0.0")).toBe(false);
  });

  // Proves: embedded IPv4 inside IPv6 is unwrapped and judged.
  it("IPv6 forms that embed IPv4", () => {
    expect(isBlockedIp("::ffff:7f00:1")).toBe(true); // mapped
    expect(isBlockedIp("64:ff9b::7f00:1")).toBe(true); // NAT64 -> 127.0.0.1
    expect(isBlockedIp("2002:7f00:1::")).toBe(true); // 6to4 -> 127.0.0.1
    expect(isBlockedIp("::ffff:0808:0808")).toBe(false); // mapped 8.8.8.8 is public
  });

  // Proves: unparseable input is blocked rather than allowed.
  it("fails closed on garbage", () => {
    for (const bad of [
      "",
      "abc",
      "1.2.3",
      "1.2.3.4.5",
      "256.1.1.1",
      "010.0.0.1",
      "fe80::1%eth0",
      "1::2::3",
      ":::",
    ]) {
      expect(isBlockedIp(bad)).toBe(true);
    }
  });
});

describe("URLs that must be accepted (guards against over-blocking)", () => {
  it("public hostname", async () => {
    const r = await assertPublicUrl("https://example.com", resolvesTo(PUBLIC));
    expect(r.ok).toBe(true);
  });
  it("public IPv4 and IPv6 literals", async () => {
    expect((await assertPublicUrl("http://8.8.8.8", neverResolve)).ok).toBe(
      true,
    );
    expect(
      (await assertPublicUrl("http://[2606:4700:4700::1111]", neverResolve)).ok,
    ).toBe(true);
  });
  it("explicit default port", async () => {
    expect(
      (await assertPublicUrl("https://example.com:443/x", resolvesTo(PUBLIC)))
        .ok,
    ).toBe(true);
  });
});

describe("section 12.2: redirects", () => {
  it.todo(
    "public URL that redirects to an internal address is blocked (Day 2: needs Playwright harness)",
  );
});
