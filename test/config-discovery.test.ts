// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import {
  claudeClients,
  DEFAULT_MAX_FAMILY_LIFETIME_SECONDS,
  DEFAULT_TTL,
  FrontdeskConfigError,
  MAX_FAMILY_LIFETIME_SECONDS,
  resolveConfig,
  type FrontdeskConfig,
  type ResolvedConfig,
} from "../src/config.ts";
import { createContext } from "../src/context.ts";
import { createFrontdesk } from "../src/frontdesk.ts";
import { authorizationServerMetadataUrl, protectedResourceMetadataUrl } from "../src/discovery.ts";
import { MemoryCodeStore, MemoryGrantStore } from "../src/memory-stores.ts";
import type { Transport } from "../src/pinned-get.ts";
import { harness, ISSUER, RESOURCE } from "./helpers.ts";

const keys = { signingKey: async () => null, verificationKey: async () => null };
const base: FrontdeskConfig = {
  issuer: ISSUER,
  resource: RESOURCE,
  scopes: ["notes:read"],
  authorizationEndpoint: "/authorize",
  tokenEndpoint: "/token",
  clientIdHosts: ["client.example.com"],
  redirectUris: ["https://client.example.com/callback"],
  allowedOrigins: [],
  keys,
  codeStore: new MemoryCodeStore(),
  grantStore: new MemoryGrantStore(),
};

describe("resolveConfig", () => {
  it("fills in the defaults, and none of them is a product value", () => {
    const config = resolveConfig(base);
    assert.deepEqual(config.resourcePaths, ["/mcp"]);
    assert.deepEqual(config.defaultScopes, ["notes:read"]);
    assert.deepEqual(config.requestableScopes, ["notes:read", "offline_access"]);
    assert.equal(config.authorizationEndpoint, "https://mcp.example.com/authorize");
    assert.equal(config.tokenEndpoint, "https://mcp.example.com/token");
    assert.equal(config.allowLoopbackRedirects, false);
    assert.equal(config.codeTtlSeconds, DEFAULT_TTL.authorizationCode);
    assert.equal(config.accessTtlSeconds, 600);
    assert.equal(config.refreshTtlSeconds, 30 * 86_400);
    assert.equal(config.refreshTokenReuse, "revoke-family");
    assert.equal(config.maxFamilyLifetimeSeconds, 30 * 86_400);
    assert.equal(DEFAULT_MAX_FAMILY_LIFETIME_SECONDS, 2_592_000);
    assert.equal(config.now, Date.now);
    assert.equal(config.resourceName, undefined);
  });

  it("takes absolute endpoints, explicit paths, lifetimes and the preset", () => {
    const config = resolveConfig({
      ...base,
      ...claudeClients,
      issuer: "http://localhost:3000",
      resource: "http://localhost:3000",
      resourcePaths: ["/mcp", "/mcp/stream"],
      tokenEndpoint: "https://auth.example.com/oauth/token",
      ttl: { authorizationCode: 30, accessToken: 300, refreshToken: 3600 },
      refreshTokenReuse: "refuse",
      maxFamilyLifetimeSeconds: 7 * 86_400,
    });
    assert.equal(config.tokenEndpoint, "https://auth.example.com/oauth/token");
    assert.equal(config.authorizationEndpoint, "http://localhost:3000/authorize");
    assert.deepEqual(config.clientIdHosts, ["claude.ai", "claude.com"]);
    assert.equal(config.allowLoopbackRedirects, true);
    assert.deepEqual([config.codeTtlSeconds, config.accessTtlSeconds, config.refreshTtlSeconds], [30, 300, 3600]);
    assert.equal(config.refreshTokenReuse, "refuse");
    assert.equal(config.maxFamilyLifetimeSeconds, 7 * 86_400);
    assert.equal(resolveConfig({ ...base, maxFamilyLifetimeSeconds: MAX_FAMILY_LIFETIME_SECONDS }).maxFamilyLifetimeSeconds, 365 * 86_400);
  });

  const bad: [string, Partial<Record<keyof FrontdeskConfig, unknown>>, RegExp][] = [
    ["a non-string issuer", { issuer: 1 }, /issuer must be a string/],
    ["an issuer that is not a URL", { issuer: "mcp.example.com" }, /issuer is not a URL/],
    ["a plain-http issuer off loopback", { issuer: "http://mcp.example.com" }, /issuer must be https/],
    ["an issuer with a trailing slash", { issuer: "https://mcp.example.com/" }, /issuer must be canonical/],
    ["an upper-case resource", { resource: "https://MCP.example.com/mcp" }, /resource must be canonical/],
    ["a resource with a fragment", { resource: "https://mcp.example.com/mcp#x" }, /resource must be canonical/],
    ["a resource with a query", { resource: "https://mcp.example.com/mcp?x" }, /resource must be canonical/],
    ["a resource with userinfo", { resource: "https://u@mcp.example.com/mcp" }, /resource must be canonical/],
    ["no scopes", { scopes: [] }, /scopes must not be empty/],
    ["scopes that are not strings", { scopes: ["a", 2] }, /scopes must be an array/],
    ["a scope with a space", { scopes: ["a b"] }, /not a valid scope token/],
    ["offline_access as a resource scope", { scopes: ["offline_access"] }, /not a resource scope/],
    ["default scopes outside scopes", { defaultScopes: ["notes:write"] }, /subset of scopes/],
    ["empty default scopes", { defaultScopes: [] }, /defaultScopes must not be empty/],
    ["a relative resource path", { resourcePaths: ["mcp"] }, /absolute paths/],
    ["a resource path with a query", { resourcePaths: ["/mcp?x=1"] }, /absolute paths/],
    ["a resource path with an empty query", { resourcePaths: ["/mcp?"] }, /absolute paths/],
    ["a resource path with a fragment", { resourcePaths: ["/mcp#x"] }, /absolute paths/],
    ["a resource path with a dot segment", { resourcePaths: ["/a/../mcp"] }, /absolute paths/],
    ["a resource path that names a host", { resourcePaths: ["//mcp"] }, /absolute paths/],
    ["a list with a hole", { clientIdHosts: Object.assign([], { length: 1 }) }, /clientIdHosts must be an array of non-empty strings/],
    ["no client hosts", { clientIdHosts: [] }, /clientIdHosts must not be empty/],
    ["a client host written as a URL", { clientIdHosts: ["client.example.com", "https://client.example.com"] }, /clientIdHosts entry .* must be a bare host name/],
    ["an upper-case client host", { clientIdHosts: ["client.example.com", "Client.example.com"] }, /clientIdHosts entry .* must be a bare host name/],
    ["a client host with a trailing dot", { clientIdHosts: ["client.example.com", "client.example.com."] }, /clientIdHosts entry .* must be a bare host name/],
    ["a client host with a port", { clientIdHosts: ["client.example.com", "client.example.com:8443"] }, /clientIdHosts entry .* must be a bare host name/],
    ["a client host with the default port", { clientIdHosts: ["client.example.com", "client.example.com:443"] }, /clientIdHosts entry .* must be a bare host name/],
    ["a client host with a path", { clientIdHosts: ["client.example.com", "client.example.com/oauth"] }, /clientIdHosts entry .* must be a bare host name/],
    ["a client host with userinfo", { clientIdHosts: ["client.example.com", "u@client.example.com"] }, /clientIdHosts entry .* must be a bare host name/],
    ["a client host with whitespace", { clientIdHosts: ["client.example.com", " client.example.com"] }, /clientIdHosts entry .* must be a bare host name/],
    ["a wildcard client host", { clientIdHosts: ["client.example.com", "*.example.com"] }, /clientIdHosts entry .* must be a bare host name/],
    ["a client host with an empty label", { clientIdHosts: ["client..example.com"] }, /clientIdHosts entry .* must be a bare host name/],
    ["a client host with a label that ends in a hyphen", { clientIdHosts: ["client-.example.com"] }, /clientIdHosts entry .* must be a bare host name/],
    ["a client host with a label over 63 characters", { clientIdHosts: [`${"a".repeat(64)}.example.com`] }, /clientIdHosts entry .* must be a bare host name/],
    ["a client host in a short IPv4 form", { clientIdHosts: ["192.0.513"] }, /clientIdHosts entry .* must be a bare host name/],
    ["an IPv4 client host", { clientIdHosts: ["client.example.com", "192.0.2.1"] }, /clientIdHosts entry .* must be a bare host name/],
    ["an IPv6 client host", { clientIdHosts: ["client.example.com", "[2001:db8::1]"] }, /clientIdHosts entry .* must be a bare host name/],
    ["a client host the URL parser cannot read", { clientIdHosts: ["client.example.com", "client example"] }, /clientIdHosts entry .* must be a bare host name/],
    ["an http redirect URI", { redirectUris: ["http://client.example.com/cb"] }, /canonical https URL/],
    ["a redirect URI with a fragment", { redirectUris: ["https://client.example.com/cb#x"] }, /canonical https URL/],
    ["no redirect URIs and no loopback", { redirectUris: [] }, /no redirect URI could ever be accepted/],
    ["an allowed origin with a path", { allowedOrigins: ["https://app.example.com/"] }, /must be an origin/],
    ["a missing allowed origins list", { allowedOrigins: undefined }, /allowedOrigins must be an array/],
    ["an empty endpoint", { tokenEndpoint: "" }, /tokenEndpoint must be a path or a URL/],
    ["an endpoint path that names another host", { tokenEndpoint: "//evil.example.net/token" }, /tokenEndpoint must be a path/],
    ["an endpoint path that names another host with a backslash", { authorizationEndpoint: "/\\evil.example.net/a" }, /authorizationEndpoint must be a path/],
    ["an http endpoint", { authorizationEndpoint: "http://auth.example.com/a" }, /authorizationEndpoint must be https/],
    ["a zero lifetime", { ttl: { accessToken: 0 } }, /ttl.accessToken must be a positive integer/],
    ["a fractional lifetime", { ttl: { refreshToken: 1.5 } }, /ttl.refreshToken/],
    ["a zero family lifetime", { maxFamilyLifetimeSeconds: 0 }, /maxFamilyLifetimeSeconds must be a positive integer/],
    ["a fractional family lifetime", { maxFamilyLifetimeSeconds: 1.5 }, /maxFamilyLifetimeSeconds must be a positive integer/],
    ["a family lifetime over a year", { maxFamilyLifetimeSeconds: 365 * 86_400 + 1 }, /maxFamilyLifetimeSeconds must be at most 31536000 seconds \(365 days\)/],
    ["a family lifetime past any date", { maxFamilyLifetimeSeconds: 1e306 }, /maxFamilyLifetimeSeconds must be at most 31536000/],
    ["a resource path the URL parser cannot read", { resourcePaths: ["//["] }, /absolute paths/],
    ["a code store without the tombstone methods", { codeStore: { put: async () => undefined, take: async () => null } }, /codeStore must implement put, take, markReplayed and wasReplayed/],
    ["an unknown reuse policy", { refreshTokenReuse: "ignore" }, /refreshTokenReuse must be/],
    ["NAT64 prefixes that are not a list", { clientMetadata: { nat64Prefixes: "2600:db8::/32" } }, /clientMetadata.nat64Prefixes must be an array of non-empty strings/],
    ["null for the NAT64 prefixes", { clientMetadata: { nat64Prefixes: null } }, /clientMetadata.nat64Prefixes must be an array of non-empty strings/],
    ["a NAT64 prefix without a length", { clientMetadata: { nat64Prefixes: ["2600:db8::/32", "2600:db8::"] } }, /clientMetadata.nat64Prefixes entry "2600:db8::" must be/],
    ["a NAT64 prefix of another length", { clientMetadata: { nat64Prefixes: ["2600:db8::/44"] } }, /clientMetadata.nat64Prefixes entry .* must be an IPv6 prefix of length 32, 40, 48, 56, 64 or 96/],
    ["a NAT64 prefix with bits after its length", { clientMetadata: { nat64Prefixes: ["2600:db8:1::/32"] } }, /clientMetadata.nat64Prefixes entry .* nothing after the prefix/],
    ["an IPv4 range as a NAT64 prefix", { clientMetadata: { nat64Prefixes: ["10.0.0.0/32"] } }, /clientMetadata.nat64Prefixes entry .* must be an IPv6 prefix/],
    ["more than 16 NAT64 prefixes", { clientMetadata: { nat64Prefixes: Array<string>(17).fill("2600:db8::/32") } }, /clientMetadata.nat64Prefixes must have at most 16 entries/],
    ["no key provider", { keys: undefined }, /keys is required/],
    ["no code store", { codeStore: null }, /codeStore is required/],
    ["no grant store", { grantStore: undefined }, /grantStore is required/],
  ];
  for (const [what, change, message] of bad) {
    it(`refuses ${what}`, () => {
      assert.throws(
        () => resolveConfig({ ...base, ...change } as FrontdeskConfig),
        (err: unknown) => err instanceof FrontdeskConfigError && message.test(err.message) && err.message.startsWith("mcp-frontdesk config: "),
      );
    });
  }

  it("takes up to 16 NAT64 prefixes, and none when the setting is left out", () => {
    const nat64Prefixes = Array.from({ length: 16 }, (_, i) => `2600:db8:${i.toString(16)}::/48`);
    assert.deepEqual(resolveConfig({ ...base, clientMetadata: { nat64Prefixes } }).nat64Prefixes, nat64Prefixes);
    for (const clientMetadata of [undefined, {}, { nat64Prefixes: [] }]) {
      assert.deepEqual(resolveConfig({ ...base, ...(clientMetadata ? { clientMetadata } : {}) }).nat64Prefixes, []);
    }
  });

  it("takes a resolved config without NAT64 prefixes, as one built before there was such a setting", () => {
    const { nat64Prefixes, ...earlier } = resolveConfig(base);
    assert.deepEqual(nat64Prefixes, []);
    const resolved: ResolvedConfig = earlier;
    assert.doesNotThrow(() => createContext(base, resolved));
  });

  it("refuses no config at all", () => {
    assert.throws(() => resolveConfig(null as never), /a config object is required/);
    assert.throws(() => createFrontdesk(undefined as never), FrontdeskConfigError);
  });

  it("accepts client hosts in the form a parsed client_id carries, an internationalized name in its ASCII form", () => {
    const clientIdHosts = ["client.example.com", "localhost", "my_app.example.com", `${"a".repeat(63)}.example.com`, "xn--bcher-kva.example"];
    assert.deepEqual(resolveConfig({ ...base, clientIdHosts }).clientIdHosts, clientIdHosts);
    assert.throws(() => resolveConfig({ ...base, clientIdHosts: ["b\u00fccher.example"] }), /clientIdHosts entry .* must be a bare host name/);
  });

  it("accepts loopback redirects with no hosted URIs", () => {
    assert.equal(resolveConfig({ ...base, redirectUris: [], allowLoopbackRedirects: true }).redirectUris.length, 0);
  });
});

describe("discovery documents", () => {
  it("serves RFC 9728 and RFC 8414 documents built only from the config", async () => {
    const h = await harness({ resourceName: "Example Notes" });
    assert.deepEqual(h.fd.protectedResourceMetadata(), {
      resource: RESOURCE,
      authorization_servers: [ISSUER],
      scopes_supported: ["notes:read", "notes:write"],
      bearer_methods_supported: ["header"],
      resource_name: "Example Notes",
    });
    assert.deepEqual(h.fd.authorizationServerMetadata(), {
      issuer: ISSUER,
      authorization_endpoint: `${ISSUER}/authorize`,
      token_endpoint: `${ISSUER}/token`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none"],
      client_id_metadata_document_supported: true,
      scopes_supported: ["notes:read", "notes:write", "offline_access"],
      authorization_response_iss_parameter_supported: true,
    });
    assert.equal("registration_endpoint" in h.fd.authorizationServerMetadata(), false);
    assert.equal("jwks_uri" in h.fd.authorizationServerMetadata(), false);
    assert.equal("resource_name" in (await harness()).fd.protectedResourceMetadata(), false);
  });

  it("builds the well-known URLs, path-inserted", () => {
    assert.equal(protectedResourceMetadataUrl("https://mcp.example.com/mcp"), "https://mcp.example.com/.well-known/oauth-protected-resource/mcp");
    assert.equal(protectedResourceMetadataUrl("https://mcp.example.com"), "https://mcp.example.com/.well-known/oauth-protected-resource");
    assert.equal(authorizationServerMetadataUrl("https://mcp.example.com"), "https://mcp.example.com/.well-known/oauth-authorization-server");
    assert.equal(authorizationServerMetadataUrl("https://auth.example.com/tenant-a"), "https://auth.example.com/.well-known/oauth-authorization-server/tenant-a");
  });

  it("answers both PRM forms and the AS document as public, cacheable JSON, and nothing else", async () => {
    const h = await harness();
    for (const [path, key] of [
      ["/.well-known/oauth-protected-resource/mcp", "resource"],
      ["/.well-known/oauth-protected-resource", "resource"],
      ["/.well-known/oauth-authorization-server", "issuer"],
    ] as const) {
      const res = h.fd.handleDiscovery(new Request(`${ISSUER}${path}`))!;
      assert.equal(res.status, 200, path);
      assert.equal(res.headers.get("content-type"), "application/json");
      assert.equal(res.headers.get("cache-control"), "public, max-age=3600");
      assert.equal(res.headers.get("access-control-allow-origin"), "*");
      assert.ok(key in ((await res.json()) as object));
    }
    assert.equal(h.fd.handleDiscovery(new Request(`${ISSUER}/.well-known/other`)), null);
    assert.equal(h.fd.handleDiscovery(new Request(`${ISSUER}/mcp`)), null);
  });

  it("answers HEAD with no body, OPTIONS with CORS, and refuses other methods", async () => {
    const h = await harness();
    const url = `${ISSUER}/.well-known/oauth-authorization-server`;
    const head = h.fd.handleDiscovery(new Request(url, { method: "HEAD" }))!;
    assert.equal(head.status, 200);
    assert.equal(await head.text(), "");
    const options = h.fd.handleDiscovery(new Request(url, { method: "OPTIONS" }))!;
    assert.equal(options.status, 204);
    assert.equal(options.headers.get("access-control-allow-methods"), "GET");
    const post = h.fd.handleDiscovery(new Request(url, { method: "POST" }))!;
    assert.equal(post.status, 405);
    assert.equal(post.headers.get("allow"), "GET, HEAD, OPTIONS");
  });

  it("serves a resource at the origin root and an issuer with a path", async () => {
    const h = await harness({ resource: ISSUER, issuer: "https://mcp.example.com/tenant-a" });
    assert.ok(h.fd.handleDiscovery(new Request(`${ISSUER}/.well-known/oauth-protected-resource`)));
    assert.ok(h.fd.handleDiscovery(new Request(`${ISSUER}/.well-known/oauth-authorization-server/tenant-a`)));
    assert.equal(h.fd.handleDiscovery(new Request(`${ISSUER}/.well-known/oauth-authorization-server`)), null);
    assert.deepEqual(h.fd.config.resourcePaths, ["/"]);
    assert.equal(h.fd.protectedResourceMetadataUrl, `${ISSUER}/.well-known/oauth-protected-resource`);
  });
});

describe("the default client metadata fetch", () => {
  it("goes through the SSRF guard with the system resolver, refusing an internal host before any lookup", async () => {
    const fd = createFrontdesk({ ...base, clientIdHosts: ["client.localhost"] });
    const check = await fd.checkAuthorizeRequest({ client_id: "https://client.localhost/m.json" });
    assert.deepEqual(check, { ok: false, kind: "page", error: "invalid_client" });
  });

  it("gives the guard the NAT64 prefixes of the config", async () => {
    let connections = 0;
    const transport: Transport = {
      port: 0,
      request: () => {
        connections += 1;
        throw new Error("no connection in this test");
      },
    };
    const fetchWith = async (nat64Prefixes: string[] | undefined) => {
      const resolveHost = async () => [{ address: "2600:db8:122:344::10.1.2.3", family: 6 }];
      const config: FrontdeskConfig = { ...base, clientMetadata: { resolveHost, ...(nat64Prefixes ? { nat64Prefixes } : {}) } };
      return createContext(config, resolveConfig(config), transport).clientMetadata.fetch("https://client.example.com/m.json");
    };
    assert.deepEqual(await fetchWith(["2600:db8:122:344::/96"]), { ok: false, reason: "blocked" });
    assert.equal(connections, 0);
    await assert.rejects(fetchWith(undefined), /no connection in this test/);
    assert.equal(connections, 1);
  });
});
