import { promises as dns } from "node:dns";
import { isIP } from "node:net";

export type Resolver = (
  hostname: string,
) => Promise<{ address: string; family: number }[]>;

export type UrlCheck =
  | { ok: true; url: URL; addresses: string[] }
  | { ok: false; reason: string };

// `all: true` returns EVERY address the name resolves to. We must see all of them:
// an attacker can publish one public and one private A record and hope we only check the first.
export const defaultResolver: Resolver = (hostname) =>
  dns.lookup(hostname, { all: true });

/*
 * IP parsing. We parse addresses into numbers instead of regex-matching strings, 
 * because string matching is where SSRF filters get bypassed.
 * Anything we cannot parse is treated as BLOCKED (fail closed).
 */

function parseIPv4(s: string): number | null {
  const parts = s.split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    // No leading zeros: "010" is octal to some parsers and decimal to others.
    // Disagreement between parsers is exactly how filters get bypassed, so we refuse it.
    if (!/^(0|[1-9]\d{0,2})$/.test(p)) return null;
    const octet = Number(p);
    if (octet > 255) return null;
    n = n * 256 + octet;
  }
  return n;
}

function parseIPv6(input: string): bigint | null {
  if (input.includes("%")) return null; // zone ids (fe80::1%eth0) have no business in a public URL
  let s = input;

  // Embedded IPv4, convert to two hex groups.
  if (s.includes(".")) {
    const lastColon = s.lastIndexOf(":");
    const v4 = parseIPv4(s.slice(lastColon + 1));
    if (v4 === null) return null;
    s = `${s.slice(0, lastColon + 1)}${(v4 >>> 16).toString(16)}:${(v4 & 0xffff).toString(16)}`;
  }

  const halves = s.split("::");
  if (halves.length > 2) return null; // "::" may appear at most once
  const groupsOf = (h: string) => (h === "" ? [] : h.split(":"));
  const head = groupsOf(halves[0]!);
  const tail = halves.length === 2 ? groupsOf(halves[1]!) : [];

  if (halves.length === 1 && head.length !== 8) return null;
  if (halves.length === 2 && head.length + tail.length > 7) return null;

  const fill =
    halves.length === 2
      ? Array<string>(8 - head.length - tail.length).fill("0")
      : [];
  let n = 0n;
  for (const g of [...head, ...fill, ...tail]) {
    if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
    n = (n << 16n) | BigInt(parseInt(g, 16));
  }
  return n;
}

/*
 * Blocked ranges. This is a DENYLIST because the tool must reach "any public site";
 * it covers all special-use ranges, not just the famous three.
 */

const V4_BLOCKS: [string, number][] = [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8], 
  ["100.64.0.0", 10], 
  ["127.0.0.0", 8],
  ["169.254.0.0", 16], 
  ["172.16.0.0", 12], 
  ["192.0.0.0", 24],
  ["192.0.2.0", 24], 
  ["192.88.99.0", 24], 
  ["192.168.0.0", 16], 
  ["198.18.0.0", 15], 
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 4], 
  ["240.0.0.0", 4], 
].map(([ip, p]) => [ip as string, p as number] as [string, number]);

const V4 = V4_BLOCKS.map(([ip, prefix]) => ({ base: parseIPv4(ip)!, prefix }));

const V6_BLOCKS: [string, number][] = [
  ["::", 96], // unspecified, loopback ::1, deprecated IPv4-compatible
  ["100::", 64],
  ["2001::", 32], // Teredo tunnelling
  ["2001:db8::", 32],
  ["fc00::", 7], // unique local (the IPv6 "private")
  ["fe80::", 10], 
  ["fec0::", 10], 
  ["ff00::", 8], 
];

const V6 = V6_BLOCKS.map(([ip, prefix]) => ({
  base: parseIPv6(ip)!,
  shift: BigInt(128 - prefix),
}));

const NAT64_HIGH96 = 0x0064ff9b0000000000000000n; //embeds an IPv4 address

function isBlockedV4(n: number): boolean {
  // Prefix match: two addresses share a /p network iff they agree after dropping the low (32-p) bits.
  return V4.some(
    ({ base, prefix }) => n >>> (32 - prefix) === base >>> (32 - prefix),
  );
}

function isBlockedV6(n: bigint): boolean {
  const high96 = n >> 32n;
  const low32 = Number(n & 0xffffffffn);

  if (high96 === 0xffffn) return isBlockedV4(low32);

  // embed an IPv4 address that a gateway will route to.
  if (high96 === NAT64_HIGH96) return isBlockedV4(low32);
  if (n >> 112n === 0x2002n)
    return isBlockedV4(Number((n >> 80n) & 0xffffffffn));

  return V6.some(({ base, shift }) => n >> shift === base >> shift);
}

// Is this IP somewhere the scanner must never connect?
export function isBlockedIp(ip: string): boolean {
  const bare = ip.replace(/^\[|\]$/g, "");
  const v4 = parseIPv4(bare);
  if (v4 !== null) return isBlockedV4(v4);
  const v6 = parseIPv6(bare);
  if (v6 === null) return true; // unparseable
  return isBlockedV6(v6);
}

const fail = (reason: string): UrlCheck => ({ ok: false, reason });

export async function assertPublicUrl(
  input: string,
  resolve: Resolver = defaultResolver,
): Promise<UrlCheck> {
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    return fail("not a valid URL");
  }

  // Scheme allowlist: file:, ftp:, gopher:, javascript:, data:, are all rejected by omission.
  if (url.protocol !== "http:" && url.protocol !== "https:")
    return fail(`scheme not allowed: ${url.protocol}`);

  // "http://public.com@10.0.0.1/" confuses humans and sloppy parsers about the real host.
  if (url.username || url.password)
    return fail("credentials in URL not allowed");

  // The URL parser drops default ports, so a non-empty port is a non-default one.
  if (url.port && url.port !== "80" && url.port !== "443")
    return fail(`port not allowed: ${url.port}`);

  let host = url.hostname.toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  host = host.replace(/\.$/, "");
  if (!host) return fail("empty host");

  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal")
  ) {
    return fail("local hostname not allowed");
  }

  if (isIP(host)) {
    return isBlockedIp(host)
      ? fail(`blocked address: ${host}`)
      : { ok: true, url, addresses: [host] };
  }

  // Hostname: resolve ALL addresses; reject if ANY is blocked.
  let records: { address: string; family: number }[];
  try {
    records = await resolve(host);
  } catch {
    return fail("DNS resolution failed");
  }
  if (records.length === 0) return fail("hostname resolved to nothing");

  const addresses = records.map((r) => r.address);
  const bad = addresses.find(isBlockedIp);
  if (bad) return fail(`hostname ${host} resolves to blocked address ${bad}`);

  return { ok: true, url, addresses };
}
