// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import { MemoryCodeStore, MemoryGrantStore } from "../src/memory-stores.ts";
import type { CodeRecord, CodeStore, GrantRecord, GrantStore, NewGrant, SpentCode } from "../src/stores.ts";
import { codeStoreContract, grantStoreContract } from "../src/testing.ts";
import { clock } from "./helpers.ts";

describe("the store contract suite, against the in-memory stores", () => {
  // One clock for every code store in the suite, moved by the suite's `sleep`.
  const time = clock();
  for (const c of codeStoreContract(() => new MemoryCodeStore({ now: time.now }), { sleep: async (ms) => time.advance(ms) })) it(c.name, c.run);
  for (const c of grantStoreContract(() => new MemoryGrantStore())) it(c.name, c.run);
});

describe("the contract suite's tombstone lifetime case", () => {
  it("sleeps on a real timer by default, for the whole 900 ms", async (t) => {
    // Date too: the store's default clock then moves with the timer, not with the machine.
    t.mock.timers.enable({ apis: ["setTimeout", "Date"] });
    const lifetime = codeStoreContract(() => new MemoryCodeStore()).find((c) => c.name.includes("lasts at least"))!;
    let finished = false;
    const run = lifetime.run().then(() => {
      finished = true;
    });
    // The store is in memory, so one turn of the event loop brings the case to its sleep.
    await new Promise((resolve) => setImmediate(resolve));
    t.mock.timers.tick(899);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(finished, false, "the default sleep ended before 900 ms");
    t.mock.timers.tick(1);
    await run;
    assert.equal(finished, true);
  });
});

describe("stores.ts", () => {
  it("holds the storage contracts as types alone: nothing of it exists at run time", async () => {
    assert.deepEqual(Object.keys(await import("../src/stores.ts")), []);
  });
});

describe("the contract suite catches broken stores", () => {
  /** A take that reads, yields, then deletes: two concurrent takes both win. */
  class RacyCodeStore implements CodeStore {
    readonly #map = new Map<string, CodeRecord>();
    async put(hash: string, record: CodeRecord) {
      this.#map.set(hash, record);
    }
    async take(hash: string) {
      const record = this.#map.get(hash) ?? null;
      await new Promise((resolve) => setImmediate(resolve));
      this.#map.delete(hash);
      return record;
    }
    async markReplayed() {
      return null;
    }
    async wasReplayed() {
      return false;
    }
  }

  /** Atomic takes, but the tombstone is written by every take, so a replay's take overwrites the family. */
  class OverwritingCodeStore extends MemoryCodeStore {
    readonly #families = new Map<string, string>();
    override async take(hash: string, spent: SpentCode) {
      this.#families.set(hash, spent.familyId);
      return super.take(hash, spent);
    }
    override async markReplayed(hash: string) {
      return (await super.markReplayed(hash)) === null ? null : (this.#families.get(hash) ?? null);
    }
  }

  /** Atomic takes, and no tombstone at all. */
  class ForgetfulCodeStore extends MemoryCodeStore {
    override async markReplayed() {
      return null;
    }
  }

  /** A rotate that checks, yields, then writes. */
  class RacyGrantStore extends MemoryGrantStore implements GrantStore {
    override async rotate(id: string, _now: Date, successor: NewGrant) {
      await new Promise((resolve) => setImmediate(resolve));
      const rows = await this.findAll(id);
      if (!rows) return "revoked" as const;
      await this.insert(successor);
      return "rotated" as const;
    }
    async findAll(_id: string) {
      return true;
    }
  }

  /** A revokeFamily that reads the family, yields, then stamps only the rows it read. */
  class SnapshotRevokeStore implements GrantStore {
    readonly #rows = new Map<string, GrantRecord>();
    async insert(grant: NewGrant) {
      this.#rows.set(grant.id, { ...grant, rotatedAt: null, revokedAt: null });
    }
    async findByTokenHash(tokenHash: string) {
      for (const row of this.#rows.values()) if (row.tokenHash === tokenHash) return { ...row };
      return null;
    }
    async rotate(id: string, now: Date, successor: NewGrant) {
      await new Promise((resolve) => setImmediate(resolve));
      const row = this.#rows.get(id)!;
      if ([...this.#rows.values()].some((r) => r.familyId === row.familyId && r.revokedAt)) return "revoked" as const;
      row.rotatedAt = now;
      this.#rows.set(successor.id, { ...successor, rotatedAt: null, revokedAt: null });
      return "rotated" as const;
    }
    async revokeFamily(familyId: string, now: Date) {
      const snapshot = [...this.#rows.values()].filter((r) => r.familyId === familyId && !r.revokedAt);
      await new Promise((resolve) => setImmediate(resolve));
      for (const row of snapshot) row.revokedAt = now;
      return snapshot.length;
    }
    async listByUser() {
      return [];
    }
    async revokeFamilyForUser() {
      return 0;
    }
  }

  it("a non-atomic take fails the concurrency case", async () => {
    const race = codeStoreContract(() => new RacyCodeStore()).find((c) => c.name.includes("concurrent"))!;
    await assert.rejects(race.run());
  });

  it("a take that leaves no tombstone fails the tombstone case", async () => {
    const tombstone = codeStoreContract(() => new ForgetfulCodeStore()).find((c) => c.name.includes("leaves a tombstone"))!;
    await assert.rejects(tombstone.run());
  });

  it("a store that forgets a tombstone before its lifetime fails the lifetime case", async () => {
    const time = clock();
    /** Keeps each tombstone for half the lifetime it was given. */
    class ShortLivedCodeStore extends MemoryCodeStore {
      override async take(hash: string, spent: SpentCode) {
        return super.take(hash, { ...spent, ttlSeconds: spent.ttlSeconds / 2 });
      }
    }
    const lifetime = codeStoreContract(() => new ShortLivedCodeStore({ now: time.now }), { sleep: async (ms) => time.advance(ms) }).find((c) =>
      c.name.includes("lasts at least"),
    )!;
    await assert.rejects(lifetime.run(), /forgot the spent code before its lifetime/);
  });

  it("a take that replaces the tombstone of a spent code fails the replay case", async () => {
    const overwrite = codeStoreContract(() => new OverwritingCodeStore()).find((c) => c.name.includes("never replaces one"))!;
    await assert.rejects(overwrite.run(), /did not overwrite the tombstone/);
  });

  it("a store that does not keep familyCreatedAt fails the family-lifetime case", async () => {
    class DroppingStore extends MemoryGrantStore {
      override async findByTokenHash(tokenHash: string) {
        const row = await super.findByTokenHash(tokenHash);
        return row && { ...row, familyCreatedAt: row.createdAt };
      }
    }
    const kept = grantStoreContract(() => new DroppingStore()).find((c) => c.name.includes("familyCreatedAt"))!;
    await assert.rejects(kept.run());
  });

  it("a non-atomic rotate fails the concurrency case", async () => {
    const race = grantStoreContract(() => new RacyGrantStore()).find((c) => c.name.includes("concurrent"))!;
    await assert.rejects(race.run());
  });

  it("a revokeFamily that misses a successor inserted by a racing rotation fails the race case", async () => {
    const race = grantStoreContract(() => new SnapshotRevokeStore()).find((c) => c.name.includes("racing a rotation"))!;
    await assert.rejects(race.run(), /a row of a revoked family stayed live/);
  });
});

describe("MemoryCodeStore", () => {
  const record: CodeRecord = { subject: "s", clientId: "c", redirectUri: "r", codeChallenge: "x", scopes: ["a"], context: {}, authorizedAt: 0, expiresAt: 0 };
  const spent = (familyId: string, ttlSeconds = 600): SpentCode => ({ familyId, ttlSeconds });

  it("expires codes on its own clock and sweeps them on the next put", async () => {
    const time = clock();
    const store = new MemoryCodeStore({ now: time.now });
    await store.put("a", record, 60);
    await store.put("b", record, 120);
    time.advance(60_000);
    assert.equal(await store.take("a", spent("f")), null);
    await store.put("c", record, 60); // sweeps nothing more: b is still live
    assert.ok(await store.take("b", spent("f")));
    await store.put("d", record, 1);
    time.advance(1_000);
    await store.put("e", record, 60); // sweeps d
    assert.equal(await store.take("d", spent("f")), null);
  });

  it("an expired code it refuses leaves no tombstone", async () => {
    const time = clock();
    const store = new MemoryCodeStore({ now: time.now });
    await store.put("a", record, 60);
    time.advance(60_000);
    assert.equal(await store.take("a", spent("f")), null);
    assert.equal(await store.markReplayed("a"), null);
  });

  it("forgets a tombstone after its lifetime, on its own clock, and sweeps it on the next put", async () => {
    const time = clock();
    const store = new MemoryCodeStore({ now: time.now });
    await store.put("a", record, 60);
    await store.put("b", record, 60);
    assert.ok(await store.take("a", spent("fa", 120)));
    assert.ok(await store.take("b", spent("fb", 600)));
    time.advance(119_999);
    assert.equal(await store.wasReplayed("a"), false);
    assert.equal(await store.markReplayed("a"), "fa", "still remembered just before its lifetime ends");
    time.advance(1);
    assert.equal(await store.wasReplayed("a"), false, "forgotten, replay flag and all");
    assert.equal(await store.markReplayed("a"), null);
    await store.put("c", record, 60); // sweeps nothing more: b's tombstone is still live
    assert.equal(await store.markReplayed("b"), "fb");
    time.advance(600_000);
    await store.put("d", record, 60); // sweeps b's tombstone
    assert.equal(await store.markReplayed("b"), null);
  });

  it("uses the wall clock by default", async () => {
    const store = new MemoryCodeStore();
    await store.put("a", record, 60);
    assert.ok(await store.take("a", spent("f")));
    assert.equal(await store.markReplayed("a"), "f");
  });
});

describe("MemoryGrantStore", () => {
  const row = (over: Partial<NewGrant>): NewGrant => ({
    id: "r1",
    familyId: "f1",
    tokenHash: "h1",
    subject: "s",
    clientId: "c",
    scopes: ["a"],
    context: {},
    authorizedAt: new Date(0),
    familyCreatedAt: new Date(0),
    createdAt: new Date(0),
    expiresAt: new Date(1_000),
    ...over,
  });

  /** A time in minutes: the store looks for expired rows at most once in each. */
  const at = (minutes: number) => new Date(minutes * 60_000);

  it("prunes every family's expired rows on rotation, keeping live rotated ones", async () => {
    const store = new MemoryGrantStore();
    await store.insert(row({ id: "old", tokenHash: "old", expiresAt: at(0.5) }));
    await store.insert(row({ id: "head", tokenHash: "head", expiresAt: at(5) }));
    await store.insert(row({ id: "abandoned", familyId: "f2", tokenHash: "abandoned", expiresAt: new Date(at(1).getTime() - 1) }));
    await store.insert(row({ id: "edge", familyId: "f3", tokenHash: "edge", expiresAt: at(1) }));
    assert.equal(await store.rotate("head", at(1), row({ id: "next", tokenHash: "next", expiresAt: at(9) })), "rotated");
    assert.equal(await store.findByTokenHash("old"), null);
    assert.equal(await store.findByTokenHash("abandoned"), null, "a family nobody refreshes again does not stay in memory");
    assert.ok(await store.findByTokenHash("edge"), "a row is kept until its expiry has passed");
    assert.ok((await store.findByTokenHash("head"))?.rotatedAt);
    assert.equal(await store.rotate("head", at(1), row({ id: "again", tokenHash: "again" })), "taken");
  });

  it("prunes expired rows on insert, by the new row's createdAt, and a revoked family only once it has expired", async () => {
    const store = new MemoryGrantStore();
    await store.insert(row({ id: "abandoned", tokenHash: "abandoned", expiresAt: at(1) }));
    await store.insert(row({ id: "revoked", familyId: "f2", tokenHash: "revoked", expiresAt: at(3) }));
    assert.equal(await store.revokeFamily("f2", at(0.5)), 1);

    await store.insert(row({ id: "b", familyId: "f3", tokenHash: "b", createdAt: at(2), expiresAt: at(9) }));
    assert.equal(await store.findByTokenHash("abandoned"), null);
    assert.ok((await store.findByTokenHash("revoked"))?.revokedAt, "a revoked row still answers for a token that has not expired");

    await store.insert(row({ id: "c", familyId: "f4", tokenHash: "c", createdAt: at(4), expiresAt: at(9) }));
    assert.equal(await store.findByTokenHash("revoked"), null);
    assert.ok(await store.findByTokenHash("b"));
    assert.equal(await store.revokeFamily("f2", at(4)), 0);
  });

  it("looks for expired rows at most once a minute", async () => {
    const store = new MemoryGrantStore();
    await store.insert(row({ createdAt: at(1), expiresAt: at(1.5) }));
    await store.insert(row({ id: "b", familyId: "f2", tokenHash: "b", createdAt: new Date(at(2).getTime() - 1), expiresAt: at(9) }));
    assert.ok(await store.findByTokenHash("h1"), "swept again within the minute");
    await store.insert(row({ id: "c", familyId: "f3", tokenHash: "c", createdAt: at(2), expiresAt: at(9) }));
    assert.equal(await store.findByTokenHash("h1"), null);
  });

  it("keeps looking for expired rows after the clock is set back", async () => {
    const store = new MemoryGrantStore();
    await store.insert(row({ id: "ahead", familyId: "f2", tokenHash: "ahead", createdAt: at(600), expiresAt: at(900) }));
    await store.insert(row({ createdAt: at(1), expiresAt: at(2) }));
    await store.insert(row({ id: "b", familyId: "f3", tokenHash: "b", createdAt: at(3), expiresAt: at(9) }));
    assert.equal(await store.findByTokenHash("h1"), null);
  });

  it("replaces a row inserted again under the same id, its old token hash and family included", async () => {
    const store = new MemoryGrantStore();
    await store.insert(row({}));
    await store.insert(row({ tokenHash: "h2", familyId: "f2" }));
    assert.equal(await store.findByTokenHash("h1"), null);
    assert.equal(await store.revokeFamily("f1", new Date(0)), 0);
    assert.equal((await store.findByTokenHash("h2"))?.familyId, "f2");
  });

  it("answers revoked for an id it does not hold", async () => {
    assert.equal(await new MemoryGrantStore().rotate("nope", new Date(), row({})), "revoked");
  });

  it("returns copies, so a caller cannot change what is stored", async () => {
    const store = new MemoryGrantStore();
    await store.insert(row({}));
    const found = (await store.findByTokenHash("h1"))!;
    (found.scopes as string[]).push("b");
    assert.deepEqual((await store.findByTokenHash("h1"))?.scopes, ["a"]);
  });
});
