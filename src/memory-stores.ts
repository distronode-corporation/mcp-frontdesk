// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

/**
 * In-memory stores: for tests, examples and single-process servers. Everything
 * is lost on restart, and nothing is shared between processes, so a server
 * running more than one instance needs stores of its own (and must run the
 * contract suite in `mcp-frontdesk/testing` against them).
 *
 * Atomicity comes from JavaScript's single thread: each method does its reads
 * and writes without awaiting in between.
 */
import type { CodeRecord, CodeStore, GrantRecord, GrantStore, GrantSummary, NewGrant, RotateOutcome, SpentCode } from "./stores.ts";

export interface MemoryStoreOptions {
  /** Clock in milliseconds. Defaults to `Date.now`. */
  now?: () => number;
}

export class MemoryCodeStore implements CodeStore {
  readonly #codes = new Map<string, { record: CodeRecord; expiresAt: number }>();
  readonly #spent = new Map<string, { familyId: string; replayed: boolean; expiresAt: number }>();
  readonly #now: () => number;

  constructor(options: MemoryStoreOptions = {}) {
    this.#now = options.now ?? Date.now;
  }

  async put(codeHash: string, record: CodeRecord, ttlSeconds: number): Promise<void> {
    this.#sweep();
    this.#codes.set(codeHash, { record: structuredClone(record), expiresAt: this.#now() + ttlSeconds * 1000 });
  }

  async take(codeHash: string, spent: SpentCode): Promise<CodeRecord | null> {
    const entry = this.#codes.get(codeHash);
    this.#codes.delete(codeHash);
    const now = this.#now();
    if (!entry || entry.expiresAt <= now) return null;
    this.#spent.set(codeHash, { familyId: spent.familyId, replayed: false, expiresAt: now + spent.ttlSeconds * 1000 });
    return entry.record;
  }

  async markReplayed(codeHash: string): Promise<string | null> {
    const tombstone = this.#tombstone(codeHash);
    if (!tombstone) return null;
    tombstone.replayed = true;
    return tombstone.familyId;
  }

  async wasReplayed(codeHash: string): Promise<boolean> {
    return this.#tombstone(codeHash)?.replayed === true;
  }

  #tombstone(codeHash: string) {
    const tombstone = this.#spent.get(codeHash);
    if (tombstone && tombstone.expiresAt <= this.#now()) {
      this.#spent.delete(codeHash);
      return undefined;
    }
    return tombstone;
  }

  /** Drop expired codes and tombstones, so an abandoned flow does not stay in memory. */
  #sweep(): void {
    const now = this.#now();
    for (const [hash, entry] of this.#codes) if (entry.expiresAt <= now) this.#codes.delete(hash);
    for (const [hash, entry] of this.#spent) if (entry.expiresAt <= now) this.#spent.delete(hash);
  }
}

/** MemoryGrantStore looks for expired rows at most this often. */
const GRANT_SWEEP_INTERVAL_MS = 60_000;

export class MemoryGrantStore implements GrantStore {
  // One record object per row, reached by id, by token hash and through its family.
  readonly #rows = new Map<string, GrantRecord>();
  readonly #byTokenHash = new Map<string, GrantRecord>();
  readonly #families = new Map<string, Set<GrantRecord>>();
  #sweptAt = Number.NEGATIVE_INFINITY;

  async insert(grant: NewGrant): Promise<void> {
    this.#sweep(grant.createdAt);
    this.#add(grant);
  }

  async findByTokenHash(tokenHash: string): Promise<GrantRecord | null> {
    const row = this.#byTokenHash.get(tokenHash);
    return row ? structuredClone(row) : null;
  }

  async rotate(id: string, now: Date, successor: NewGrant): Promise<RotateOutcome> {
    const row = this.#rows.get(id);
    if (!row || row.revokedAt || this.#family(row.familyId).some((r) => r.revokedAt)) return "revoked";
    if (row.rotatedAt) return "taken";
    row.rotatedAt = new Date(now);
    this.#sweep(now);
    this.#add(successor);
    return "rotated";
  }

  async revokeFamily(familyId: string, now: Date): Promise<number> {
    return this.#revoke(this.#family(familyId), now);
  }

  async listByUser(subject: string, now: Date): Promise<GrantSummary[]> {
    const heads = [...this.#rows.values()].filter(
      (r) => r.subject === subject && !r.revokedAt && !r.rotatedAt && r.expiresAt > now,
    );
    return heads
      .map((r) => ({
        familyId: r.familyId,
        clientId: r.clientId,
        scopes: [...r.scopes],
        context: { ...r.context },
        authorizedAt: new Date(r.authorizedAt),
        lastRefreshedAt: new Date(r.createdAt),
        expiresAt: new Date(r.expiresAt),
      }))
      .sort((a, b) => b.authorizedAt.getTime() - a.authorizedAt.getTime());
  }

  async revokeFamilyForUser(subject: string, familyId: string, now: Date): Promise<number> {
    return this.#revoke(
      this.#family(familyId).filter((r) => r.subject === subject),
      now,
    );
  }

  #add(grant: NewGrant): void {
    const replaced = this.#rows.get(grant.id);
    if (replaced) this.#drop(replaced);
    const row: GrantRecord = { ...structuredClone(grant), rotatedAt: null, revokedAt: null };
    this.#rows.set(row.id, row);
    this.#byTokenHash.set(row.tokenHash, row);
    const family = this.#families.get(row.familyId);
    if (family) family.add(row);
    else this.#families.set(row.familyId, new Set([row]));
  }

  #drop(row: GrantRecord): void {
    this.#rows.delete(row.id);
    this.#byTokenHash.delete(row.tokenHash);
    const family = this.#families.get(row.familyId)!;
    family.delete(row);
    if (family.size === 0) this.#families.delete(row.familyId);
  }

  /**
   * Drop every expired row, whichever family it is in: a family that was
   * revoked or abandoned is never rotated again, so nothing else would. At
   * most once a minute, because one look reads every row.
   */
  #sweep(now: Date): void {
    // The distance either way: a clock set back must not put the next look off.
    if (Math.abs(now.getTime() - this.#sweptAt) < GRANT_SWEEP_INTERVAL_MS) return;
    this.#sweptAt = now.getTime();
    for (const row of this.#rows.values()) if (row.expiresAt < now) this.#drop(row);
  }

  #family(familyId: string): GrantRecord[] {
    return [...(this.#families.get(familyId) ?? [])];
  }

  #revoke(rows: GrantRecord[], now: Date): number {
    let count = 0;
    for (const row of rows) {
      if (row.revokedAt) continue;
      row.revokedAt = new Date(now);
      count += 1;
    }
    return count;
  }
}
