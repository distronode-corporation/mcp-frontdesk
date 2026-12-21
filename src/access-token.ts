// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

/**
 * Access tokens: RFC 9068 JWTs (`typ: at+jwt`), ES256, one audience (the
 * resource), short-lived.
 *
 * Claims: `iss`, `sub`, `aud`, `iat`, `exp`, `jti`, `client_id` and `scope`,
 * plus whatever `accessTokenClaims` adds. No email by default: a token is a
 * bearer credential that ends up in logs and client storage, so personal data
 * goes in only when the host asks for it.
 *
 * Verification pins every value it can: the algorithm, `typ`, the kid (no
 * "try the only key" for a token without one), issuer, exactly one audience,
 * `exp`, a maximum age equal to the configured lifetime whatever `exp` says, an
 * `iat` not in the future, and scopes this resource defines. Null is the only
 * failure signal: there is no difference between expired, forged and wrong
 * audience for the caller to leak.
 */
import { SignJWT, decodeProtectedHeader, jwtVerify, type JWTPayload } from "jose";

import type { GrantInfo, ResolvedConfig } from "./config.ts";
import { ACCESS_TOKEN_ALG, type KeyProvider, type SigningKey } from "./keys.ts";

export const ACCESS_TOKEN_TYP = "at+jwt";

/** Clock tolerance on `exp` and `iat`, in seconds. */
const CLOCK_TOLERANCE_SECONDS = 5;

/** Claims a hook may not set, because the verifier or the protocol owns them. */
export const REGISTERED_CLAIMS: ReadonlySet<string> = new Set(["iss", "sub", "aud", "exp", "iat", "nbf", "jti", "scope", "client_id"]);

export interface VerifiedAccessToken {
  subject: string;
  clientId: string;
  scopes: string[];
  tokenId: string;
  /** Seconds since the epoch. */
  issuedAt: number;
  /** Seconds since the epoch. */
  expiresAt: number;
  /** The whole verified payload, custom claims included. */
  claims: JWTPayload;
}

/**
 * Sign an access token with `key`, the key the token endpoint fetched once at
 * the start of the request (so a key that vanishes between that check and the
 * mint cannot cost a code that was already spent).
 */
export async function mintAccessToken(
  config: ResolvedConfig,
  key: SigningKey,
  grant: GrantInfo,
  extraClaims: Record<string, unknown>,
): Promise<string> {
  for (const name of Object.keys(extraClaims)) {
    if (REGISTERED_CLAIMS.has(name)) throw new TypeError(`accessTokenClaims may not set the registered claim "${name}"`);
  }
  if (grant.scopes.length === 0 || grant.scopes.some((scope) => !config.scopes.includes(scope))) {
    throw new TypeError("Refusing to mint an access token with no scope or an unknown one");
  }
  const now = Math.floor(config.now() / 1000);
  return new SignJWT({ ...extraClaims, client_id: grant.clientId, scope: grant.scopes.join(" ") })
    .setProtectedHeader({ alg: ACCESS_TOKEN_ALG, typ: ACCESS_TOKEN_TYP, kid: key.kid })
    .setIssuer(config.issuer)
    .setSubject(grant.subject)
    .setAudience(config.resource)
    .setIssuedAt(now)
    .setExpirationTime(now + config.accessTtlSeconds)
    .setJti(crypto.randomUUID())
    .sign(key.privateKey);
}

/**
 * The verified token, or null for any token that does not verify. A key provider that
 * fails is not a bad token: its error is thrown to the caller, which reports it.
 */
export async function verifyAccessToken(config: ResolvedConfig, keys: KeyProvider, token: string): Promise<VerifiedAccessToken | null> {
  let kid: unknown;
  try {
    kid = decodeProtectedHeader(token).kid;
  } catch {
    return null;
  }
  if (typeof kid !== "string" || kid === "") return null;
  // Outside the catch-all on purpose: a key backend that is down must not read as invalid_token.
  const key = await keys.verificationKey(kid);
  if (!key) return null;
  try {
    const { payload } = await jwtVerify(token, key, {
      algorithms: [ACCESS_TOKEN_ALG],
      typ: ACCESS_TOKEN_TYP,
      issuer: config.issuer,
      audience: config.resource,
      clockTolerance: CLOCK_TOLERANCE_SECONDS,
      requiredClaims: ["exp", "iat", "jti", "sub"],
      maxTokenAge: config.accessTtlSeconds,
      currentDate: new Date(config.now()),
    });
    // Exactly one audience: jose accepts an array that merely contains ours.
    if (payload.aud !== config.resource) return null;
    const { sub, jti, client_id: clientId, scope, iat, exp } = payload;
    if (typeof sub !== "string" || sub === "" || typeof jti !== "string" || jti === "") return null;
    if (typeof clientId !== "string" || clientId === "") return null;
    const scopes = typeof scope === "string" ? scope.split(" ").filter(Boolean) : [];
    if (scopes.length === 0 || scopes.some((s) => !config.scopes.includes(s))) return null;
    // jwtVerify has refused a missing or non-numeric iat and exp already.
    return { subject: sub, clientId, scopes, tokenId: jti, issuedAt: iat as number, expiresAt: exp as number, claims: payload };
  } catch {
    return null;
  }
}
