// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

/**
 * The one configuration object, checked once by `createFrontdesk`. There are
 * no product defaults: the URLs, scopes, client hosts and redirect URIs are
 * the host's. What has a default is derived from the host's own values
 * (`defaultScopes`, `resourcePaths`) or is a security parameter (the
 * lifetimes, `maxFamilyLifetimeSeconds`, `refreshTokenReuse`; see SPEC.md).
 */
import { isValidClientIdUrl } from "./client-metadata.ts";
import { parseNat64Prefix, type HostResolver } from "./ssrf.ts";
import type { KeyProvider } from "./keys.ts";
import type { CodeStore, GrantContext, GrantStore } from "./stores.ts";

/** What a grant is, as the hooks see it. */
export interface GrantInfo {
  subject: string;
  clientId: string;
  scopes: readonly string[];
  context: GrantContext;
  /** Null at the code exchange, before the family exists. */
  familyId: string | null;
  authorizedAt: Date;
}

/** The endpoints a RateLimiter is asked about. */
export type RateLimitedEndpoint = "token" | "resource";

export interface RateLimiter {
  /** True to let the request through. The host decides the key (client IP, for example). */
  allow(endpoint: RateLimitedEndpoint, request: Request): boolean | Promise<boolean>;
}

export interface Reporter {
  /** An internal fault: a store or key failure, a hook that threw. Must not throw. */
  error(where: string, err: unknown): void;
}

export type AuditEvent =
  | { type: "code.issued"; subject: string; clientId: string; scopes: readonly string[] }
  | { type: "grant.created"; subject: string; clientId: string; familyId: string; scopes: readonly string[] }
  | { type: "grant.refreshed"; subject: string; clientId: string; familyId: string }
  | {
      type: "grant.revoked";
      subject: string;
      clientId: string;
      familyId: string;
      /**
       * `no_scope`: every scope of the grant was removed from the config.
       * `family_expired`: a refresh came at or after `maxFamilyLifetimeSeconds`.
       * `code_reuse`: the code that started the family was presented again
       * while its redemption was still in flight.
       */
      reason: "reuse" | "client_mismatch" | "inactive" | "no_scope" | "family_expired" | "code_reuse" | "user";
    }
  | {
      /**
       * A spent authorization code was presented again. `familyId` is the family
       * its first redemption started, and `revoked` how many of its rows were
       * revoked now (0 when that redemption failed, or is still in flight).
       */
      type: "code.replayed";
      familyId: string;
      revoked: number;
    }
  | { type: "token.refused"; grantType: "authorization_code" | "refresh_token"; reason: string };

export interface AuditSink {
  /** Called in order. A sink that throws is reported, and never changes an answer. */
  record(event: AuditEvent): void | Promise<void>;
}

/**
 * Routes codes and refresh tokens, for a host that runs more than one
 * deployment: `wrap` decorates a value before it is handed out (with a routing
 * label a load balancer can read, say), `unwrap` returns the bare value or null
 * for one this deployment should not look up. Only the bare value is hashed
 * and stored.
 */
export interface TokenWrapper {
  wrap(kind: "code" | "refresh_token", value: string): string;
  unwrap(kind: "code" | "refresh_token", presented: string): string | null;
}

/** What to do when a refresh token that was already rotated is presented again. */
export type RefreshTokenReusePolicy = "revoke-family" | "refuse";

export interface FrontdeskConfig {
  /** The authorization server's issuer identifier (RFC 8414): https, no query or fragment. */
  issuer: string;
  /** The MCP server's canonical URI (RFC 8707, RFC 9728). Every token's audience. */
  resource: string;
  /** Request paths an access token may be used on. Defaults to the resource URL's path. */
  resourcePaths?: readonly string[];
  /** `resource_name` in the protected resource metadata. */
  resourceName?: string;
  /** The resource's scopes. `offline_access` is recognised in requests and never listed here. */
  scopes: readonly string[];
  /** Granted when a request names none of `scopes`. Defaults to all of `scopes`. */
  defaultScopes?: readonly string[];
  /** The consent page, as a path under the issuer's origin or an absolute URL. */
  authorizationEndpoint: string;
  /** The token endpoint, as a path under the issuer's origin or an absolute URL. */
  tokenEndpoint: string;
  /**
   * Hosts whose Client ID Metadata Documents are accepted: exact, bare host
   * names in lower case (`client.example.com`), with no scheme, port, path,
   * wildcard or trailing dot, and no IP literal. An internationalized name goes
   * in its ASCII (`xn--`) form.
   */
  clientIdHosts: readonly string[];
  /** Exact redirect URIs a client document may list (hosted callbacks). */
  redirectUris: readonly string[];
  /** Also accept `http://localhost`, `127.0.0.1` and `[::1]` redirects, any port (RFC 8252). Default false. */
  allowLoopbackRedirects?: boolean;
  /**
   * Origins allowed to call the token endpoint and the resource from a browser.
   * A request carrying any other `Origin` is refused (MCP's DNS-rebinding rule).
   * Requests without an `Origin` header (server-side clients) are unaffected.
   */
  allowedOrigins: readonly string[];
  /** Lifetimes in seconds. */
  ttl?: { authorizationCode?: number; accessToken?: number; refreshToken?: number };
  keys: KeyProvider;
  codeStore: CodeStore;
  grantStore: GrantStore;
  rateLimiter?: RateLimiter;
  reporter?: Reporter;
  audit?: AuditSink;
  /** Default "revoke-family". See SECURITY-MODEL.md for the trade-off. */
  refreshTokenReuse?: RefreshTokenReusePolicy;
  /**
   * The absolute lifetime of a grant family, in seconds from its first sign-in
   * (the code exchange). A refresh at or after it is refused and revokes the
   * family, however recently the family was refreshed; the person signs in
   * again. Default 30 days (`DEFAULT_MAX_FAMILY_LIFETIME_SECONDS`), at most
   * 365 days (`MAX_FAMILY_LIFETIME_SECONDS`).
   */
  maxFamilyLifetimeSeconds?: number;
  /**
   * Extra access-token claims (an email, a tenant id). Registered claims
   * (`iss`, `sub`, `aud`, `exp`, `iat`, `nbf`, `jti`, `scope`, `client_id`)
   * cannot be set here.
   */
  accessTokenClaims?: (grant: GrantInfo) => Record<string, unknown> | Promise<Record<string, unknown>>;
  /**
   * Is this grant still allowed? Asked at the code exchange and at every
   * refresh, before anything is minted (has the person left the tenant, reset
   * their password since `authorizedAt`?). False refuses with `invalid_grant`
   * and, on a refresh, revokes the family.
   */
  isGrantActive?: (grant: GrantInfo) => boolean | Promise<boolean>;
  tokenWrapper?: TokenWrapper;
  /** How client metadata documents are fetched. */
  clientMetadata?: {
    /** Replaces the system resolver (the SSRF guard still checks every address). */
    resolveHost?: HostResolver;
    /**
     * The NAT64 prefixes of the network the server runs in, when it uses its
     * own: `["2001:db8:122:344::/96"]`. An address in one of them is also judged
     * by the IPv4 address inside it. A prefix has to be named here to be
     * recognised; the well-known `64:ff9b::/96` always is. Each is an IPv6
     * prefix of length 32, 40, 48, 56, 64 or 96 (RFC 6052). At most 16.
     */
    nat64Prefixes?: readonly string[];
    /**
     * Replaces the guarded fetch entirely. The SSRF guard does NOT run: use it
     * only where every client_id host is trusted, or in tests. The deadline,
     * the 5 KB cap and every document check still apply.
     */
    unsafeFetchClientMetadata?: (url: string, init: { signal: AbortSignal }) => Promise<Response>;
  };
  /** Clock in milliseconds. Defaults to `Date.now`. */
  now?: () => number;
}

export interface ResolvedConfig {
  issuer: string;
  resource: string;
  resourcePaths: readonly string[];
  resourceName: string | undefined;
  scopes: readonly string[];
  defaultScopes: readonly string[];
  /** `scopes` plus `offline_access`: what a request may name without `invalid_scope`. */
  requestableScopes: readonly string[];
  authorizationEndpoint: string;
  tokenEndpoint: string;
  clientIdHosts: readonly string[];
  redirectUris: readonly string[];
  allowLoopbackRedirects: boolean;
  allowedOrigins: readonly string[];
  /** Left out is none, as in a config resolved before there was such a setting. */
  nat64Prefixes?: readonly string[];
  codeTtlSeconds: number;
  accessTtlSeconds: number;
  refreshTtlSeconds: number;
  refreshTokenReuse: RefreshTokenReusePolicy;
  maxFamilyLifetimeSeconds: number;
  now: () => number;
}

export const OFFLINE_ACCESS = "offline_access";

/** Default lifetimes, in seconds. */
export const DEFAULT_TTL = { authorizationCode: 60, accessToken: 600, refreshToken: 30 * 24 * 60 * 60 } as const;

/** The default absolute lifetime of a grant family: 30 days, in seconds. */
export const DEFAULT_MAX_FAMILY_LIFETIME_SECONDS = 30 * 24 * 60 * 60;

/**
 * The most `maxFamilyLifetimeSeconds` may be: 365 days, in seconds. A family
 * that may live longer than a year is not bounded in any useful sense, and the
 * cap keeps every expiry computed from it far inside what a Date can hold.
 */
export const MAX_FAMILY_LIFETIME_SECONDS = 365 * 24 * 60 * 60;

const MAX_NAT64_PREFIXES = 16;

/** RFC 6749 section 3.3 scope-token. */
const SCOPE_TOKEN = /^[\x21\x23-\x5b\x5d-\x7e]+$/;

const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);

export class FrontdeskConfigError extends Error {
  constructor(message: string) {
    super(`mcp-frontdesk config: ${message}`);
    this.name = "FrontdeskConfigError";
  }
}

function fail(message: string): never {
  throw new FrontdeskConfigError(message);
}

/** https, or http on a loopback host (for local development). */
function secureOrLoopback(url: URL): boolean {
  return url.protocol === "https:" || (url.protocol === "http:" && LOOPBACK.has(url.hostname));
}

function parseUrl(name: string, raw: unknown): URL {
  if (typeof raw !== "string") fail(`${name} must be a string`);
  try {
    return new URL(raw);
  } catch {
    return fail(`${name} is not a URL`);
  }
}

/** A URL in its canonical form: no trailing slash on an empty path, no query, no fragment. */
export function canonicalUrl(url: URL): string {
  return url.pathname === "/" ? url.origin : `${url.origin}${url.pathname}`;
}

function checkIdentifier(name: string, raw: unknown): string {
  const url = parseUrl(name, raw);
  if (!secureOrLoopback(url)) fail(`${name} must be https (http only on a loopback host)`);
  // The canonical form drops userinfo, query and fragment, so one comparison refuses all of them.
  if (canonicalUrl(url) !== raw) {
    fail(`${name} must be canonical: lower-case scheme and host, no trailing slash, no userinfo, query or fragment`);
  }
  return raw as string;
}

function stringList(name: string, raw: unknown, allowEmpty: boolean): string[] {
  // The copy turns a hole, which every() would skip, into undefined.
  if (!Array.isArray(raw) || ![...raw].every((entry) => typeof entry === "string" && entry !== "")) {
    fail(`${name} must be an array of non-empty strings`);
  }
  if (!allowEmpty && raw.length === 0) fail(`${name} must not be empty`);
  return [...(raw as string[])];
}

/** One label of a host name in its ASCII form, with the underscore some hosts use. */
const HOST_LABEL = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/;

/**
 * Is `raw` a host name exactly as the URL parser gives it for a client_id? An
 * entry in any other form would match no client, and every one of them would be
 * refused with nothing to say why.
 */
function isClientIdHost(raw: string): boolean {
  return raw.split(".").every((label) => HOST_LABEL.test(label)) && isValidClientIdUrl(`https://${raw}/x`);
}

/**
 * Is `raw` a canonical absolute path: no host, query, fragment or dot segment,
 * nothing the URL parser would rewrite? A path the parser refuses outright (it
 * reads `//[` as a broken host) is not one either.
 */
function isCanonicalPath(raw: string): boolean {
  if (!raw.startsWith("/")) return false;
  try {
    return new URL(raw, "https://path.invalid").pathname === raw;
  } catch {
    return false;
  }
}

function endpoint(name: string, raw: unknown, issuer: string): string {
  if (typeof raw !== "string" || raw === "") fail(`${name} must be a path or a URL`);
  let url: URL;
  if (raw.startsWith("/")) {
    // A path resolves against the issuer's origin. `//host/x` (or `/\host/x`) would name another host.
    url = new URL(raw, new URL(issuer).origin);
    if (url.origin !== new URL(issuer).origin) fail(`${name} must be a path on the issuer's origin, or an absolute URL`);
  } else {
    url = parseUrl(name, raw);
  }
  if (!secureOrLoopback(url)) fail(`${name} must be https (http only on a loopback host)`);
  return url.href;
}

function seconds(name: string, raw: number | undefined, fallback: number, max = Number.POSITIVE_INFINITY): number {
  const value = raw ?? fallback;
  if (!Number.isInteger(value) || value <= 0) fail(`${name} must be a positive integer number of seconds`);
  if (value > max) fail(`${name} must be at most ${max} seconds (${max / 86_400} days)`);
  return value;
}

const ttl = (name: string, raw: number | undefined, fallback: number) => seconds(`ttl.${name}`, raw, fallback);

export function resolveConfig(config: FrontdeskConfig): ResolvedConfig {
  if (typeof config !== "object" || config === null) fail("a config object is required");
  const issuer = checkIdentifier("issuer", config.issuer);
  const resource = checkIdentifier("resource", config.resource);

  const scopes = stringList("scopes", config.scopes, false);
  for (const scope of scopes) {
    if (!SCOPE_TOKEN.test(scope)) fail(`scope "${scope}" is not a valid scope token`);
    if (scope === OFFLINE_ACCESS) fail(`"${OFFLINE_ACCESS}" is not a resource scope; it is recognised without being listed`);
  }
  const defaultScopes = config.defaultScopes === undefined ? scopes : stringList("defaultScopes", config.defaultScopes, false);
  if (defaultScopes.some((scope) => !scopes.includes(scope))) fail("defaultScopes must be a subset of scopes");

  const resourcePaths =
    config.resourcePaths === undefined ? [new URL(resource).pathname] : stringList("resourcePaths", config.resourcePaths, false);
  // The gate compares them with a request's pathname, which never holds a query or a fragment.
  if (!resourcePaths.every(isCanonicalPath)) fail("resourcePaths must be absolute paths, canonical, with no query or fragment");

  const clientIdHosts = stringList("clientIdHosts", config.clientIdHosts, false);
  for (const host of clientIdHosts) {
    if (!isClientIdHost(host)) {
      fail(`clientIdHosts entry "${host}" must be a bare host name: lower case, no scheme, port, path, wildcard or trailing dot, not an IP literal, an internationalized name in its xn-- form`);
    }
  }
  const redirectUris = stringList("redirectUris", config.redirectUris, true);
  for (const uri of redirectUris) {
    const url = parseUrl("redirectUris entry", uri);
    if (url.protocol !== "https:" || url.href !== uri || uri.includes("#")) {
      fail(`redirect URI ${uri} must be a canonical https URL with no fragment`);
    }
  }
  const allowLoopbackRedirects = config.allowLoopbackRedirects ?? false;
  if (redirectUris.length === 0 && !allowLoopbackRedirects) fail("no redirect URI could ever be accepted");
  const allowedOrigins = stringList("allowedOrigins", config.allowedOrigins, true);
  for (const origin of allowedOrigins) {
    if (parseUrl("allowedOrigins entry", origin).origin !== origin) fail(`allowed origin ${origin} must be an origin`);
  }

  const ownPrefixes = config.clientMetadata?.nat64Prefixes;
  const nat64Prefixes = ownPrefixes === undefined ? [] : stringList("clientMetadata.nat64Prefixes", ownPrefixes, true);
  if (nat64Prefixes.length > MAX_NAT64_PREFIXES) fail(`clientMetadata.nat64Prefixes must have at most ${MAX_NAT64_PREFIXES} entries`);
  for (const prefix of nat64Prefixes) {
    if (!parseNat64Prefix(prefix)) {
      fail(`clientMetadata.nat64Prefixes entry "${prefix}" must be an IPv6 prefix of length 32, 40, 48, 56, 64 or 96 with nothing after the prefix, like 2001:db8:122:344::/96`);
    }
  }

  if (config.refreshTokenReuse !== undefined && config.refreshTokenReuse !== "revoke-family" && config.refreshTokenReuse !== "refuse") {
    fail('refreshTokenReuse must be "revoke-family" or "refuse"');
  }
  for (const [name, value] of [
    ["keys", config.keys],
    ["codeStore", config.codeStore],
    ["grantStore", config.grantStore],
  ] as const) {
    if (typeof value !== "object" || value === null) fail(`${name} is required`);
  }
  // Checked here rather than at the first replay: a store without the tombstone
  // would otherwise run, and a replayed code would quietly revoke nothing.
  const codeStore = config.codeStore as unknown as Record<string, unknown>;
  if (!["put", "take", "markReplayed", "wasReplayed"].every((method) => typeof codeStore[method] === "function")) {
    fail("codeStore must implement put, take, markReplayed and wasReplayed (see the store contract in mcp-frontdesk/testing)");
  }

  return {
    issuer,
    resource,
    resourcePaths,
    resourceName: config.resourceName,
    scopes,
    defaultScopes,
    requestableScopes: [...scopes, OFFLINE_ACCESS],
    authorizationEndpoint: endpoint("authorizationEndpoint", config.authorizationEndpoint, issuer),
    tokenEndpoint: endpoint("tokenEndpoint", config.tokenEndpoint, issuer),
    clientIdHosts,
    redirectUris,
    allowLoopbackRedirects,
    allowedOrigins,
    nat64Prefixes,
    codeTtlSeconds: ttl("authorizationCode", config.ttl?.authorizationCode, DEFAULT_TTL.authorizationCode),
    accessTtlSeconds: ttl("accessToken", config.ttl?.accessToken, DEFAULT_TTL.accessToken),
    refreshTtlSeconds: ttl("refreshToken", config.ttl?.refreshToken, DEFAULT_TTL.refreshToken),
    refreshTokenReuse: config.refreshTokenReuse ?? "revoke-family",
    maxFamilyLifetimeSeconds: seconds(
      "maxFamilyLifetimeSeconds",
      config.maxFamilyLifetimeSeconds,
      DEFAULT_MAX_FAMILY_LIFETIME_SECONDS,
      MAX_FAMILY_LIFETIME_SECONDS,
    ),
    now: config.now ?? Date.now,
  };
}

/**
 * Claude's client hosts and hosted callbacks, as a named preset. Spread it into
 * the config: `createFrontdesk({ ...claudeClients, issuer, ... })`. Nothing is
 * accepted from Claude unless the host does so.
 *
 * - `claude.ai` hosts the client metadata documents of Claude's apps and of
 *   Claude Code; `claude.com` is admitted for a move of the hosted callback.
 * - The hosted apps call back to `/api/mcp/auth_callback` on either host.
 * - Claude Code is a native client: it uses a loopback redirect with an
 *   ephemeral port.
 */
export const claudeClients = Object.freeze({
  clientIdHosts: Object.freeze(["claude.ai", "claude.com"]),
  redirectUris: Object.freeze(["https://claude.ai/api/mcp/auth_callback", "https://claude.com/api/mcp/auth_callback"]),
  allowLoopbackRedirects: true,
});
