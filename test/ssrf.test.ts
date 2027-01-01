// SPDX-FileCopyrightText: Distronode Corporation
//
// SPDX-License-Identifier: Apache-2.0

import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import {
  isInternalHostname,
  isPrivateOrReservedAddress,
  isPrivateOrReservedIpv4,
  isPrivateOrReservedIpv6,
  parseNat64Prefix,
  resolvePublicAddresses,
  systemResolver,
} from "../src/ssrf.ts";

describe("address classification (safety property 1)", () => {
  it("refuses every private, loopback, link-local, shared, reserved and documentation IPv4 range", () => {
    for (const ip of [
      "0.0.0.0",
      "10.1.2.3",
      "127.0.0.1",
      "169.254.169.254",
      "172.16.0.1",
      "172.31.255.255",
      "192.168.1.1",
      "100.64.0.1",
      "100.127.255.255",
      "192.0.0.8",
      "192.0.2.1",
      "198.18.0.1",
      "198.19.0.1",
      "198.51.100.7",
      "192.88.99.1",
      "192.88.99.255",
      "203.0.113.9",
      "224.0.0.1",
      "255.255.255.255",
    ]) {
      assert.equal(isPrivateOrReservedIpv4(ip), true, ip);
    }
  });

  it("allows public IPv4, including the neighbours of each refused range", () => {
    for (const ip of ["8.8.8.8", "172.15.0.1", "172.32.0.1", "100.63.0.1", "100.128.0.1", "192.0.1.1", "198.20.0.1", "198.51.101.1", "203.0.114.1", "169.253.1.1", "192.169.0.1", "223.255.255.255", "203.1.113.1", "198.52.100.1", "192.88.98.1", "192.88.100.1", "192.89.99.1"]) {
      assert.equal(isPrivateOrReservedIpv4(ip), false, ip);
    }
  });

  it("fails closed on anything that is not a dotted quad", () => {
    for (const bad of ["256.1.1.1", "1.2.3", "a.b.c.d", ""]) assert.equal(isPrivateOrReservedIpv4(bad), true, bad);
  });

  it("refuses IPv6 loopback, unspecified, local, multicast, documentation, tunnels and embedded private IPv4", () => {
    for (const ip of [
      "::",
      "::1",
      "::ffff:127.0.0.1",
      "::ffff:a9fe:a9fe",
      "::127.0.0.1",
      "::ffff:0:7f00:1",
      "64:ff9b::a00:1",
      "64:ff9b:1::1",
      "2002:a00:1::",
      "2001::1",
      "2001:db8::1",
      "2001:10::1",
      "2001:1f:ffff::1",
      "fe80::1%eth0",
      "febf::1",
      "fec0::1",
      "feff:ffff::1",
      "fc00::1",
      "fd12:3456::1",
      "ff02::1",
      "100::1",
    ]) {
      assert.equal(isPrivateOrReservedIpv6(ip), true, ip);
    }
  });

  it("allows public IPv6, including public IPv4 embedded in each translated form", () => {
    for (const ip of ["2606:4700::1111", "2606:4700:0:0:0:0:0:1111", "::ffff:8.8.8.8", "64:ff9b::808:808", "2002:808:808::", "::ffff:0:808:808", "100:1::1", "2001:4860::8888", "2001:f:ffff::1", "2001:20::1"]) {
      assert.equal(isPrivateOrReservedIpv6(ip), false, ip);
    }
  });

  it("fails closed on malformed IPv6", () => {
    for (const bad of ["1::2::3", "1:2:3", "1:2:3:4:5:6:7:8:9", "::g", "x.1.2.3", "::ffff:999.1.1.1", "1:2:3:4:5:6:7::8"]) {
      assert.equal(isPrivateOrReservedIpv6(bad), true, bad);
    }
  });

  it("classifies either family, brackets allowed", () => {
    assert.equal(isPrivateOrReservedAddress("[::1]"), true);
    assert.equal(isPrivateOrReservedAddress("10.0.0.1"), true);
    assert.equal(isPrivateOrReservedAddress("8.8.4.4"), false);
  });
});

/**
 * A prefix of each length RFC 6052 allows, and one address in it for 10.1.2.3 and one for 8.8.4.4,
 * laid out as in its section 2.2: the IPv4 bytes follow the prefix and step over bits 64 to 71.
 * Not the documentation prefix 2001:db8::/32: the guard refuses that one in any case.
 */
const NAT64_CASES = [
  { prefix: "2600:db8::/32", inner: "2600:db8:a01:203::", outer: "2600:db8:808:404::" },
  { prefix: "2600:db8:100::/40", inner: "2600:db8:10a:102:3::", outer: "2600:db8:108:804:4::" },
  { prefix: "2600:db8:122::/48", inner: "2600:db8:122:a01:2:300::", outer: "2600:db8:122:808:4:400::" },
  { prefix: "2600:db8:122:300::/56", inner: "2600:db8:122:30a:1:203::", outer: "2600:db8:122:308:8:404::" },
  { prefix: "2600:db8:122:344::/64", inner: "2600:db8:122:344:a:102:300:0", outer: "2600:db8:122:344:8:804:400:0" },
  { prefix: "2600:db8:122:344::/96", inner: "2600:db8:122:344::10.1.2.3", outer: "2600:db8:122:344::8.8.4.4" },
] as const;

const prefixes = (...list: string[]) => list.map((raw) => parseNat64Prefix(raw)!);

/** The same address, written out, with bits 64 to 71 set to `byte`. */
function withByte8(address: string, byte: number): string {
  const groups = address.split("::")[0]!.split(":");
  while (groups.length < 8) groups.push("0");
  groups[4] = ((byte << 8) | parseInt(groups[4]!, 16)).toString(16);
  return groups.join(":");
}

describe("the network's own NAT64 prefixes", () => {
  for (const { prefix, inner, outer } of NAT64_CASES) {
    it(`judges an address in ${prefix} by the IPv4 address inside`, () => {
      const named = prefixes(prefix);
      assert.equal(isPrivateOrReservedAddress(inner, named), true, inner);
      assert.equal(isPrivateOrReservedAddress(`[${inner.toUpperCase()}]`, named), true, inner);
      assert.equal(isPrivateOrReservedAddress(outer, named), false, outer);
    });

    it(`treats an address in ${prefix} as any other while the prefix is not named`, () => {
      for (const named of [undefined, [], prefixes("2600:db9::/32")]) {
        assert.equal(isPrivateOrReservedAddress(inner, named), false, inner);
        assert.equal(isPrivateOrReservedAddress(outer, named), false, outer);
      }
    });
  }

  it("steps over bits 64 to 71, whatever they hold", () => {
    // A prefix of 96 bits fixes them, so this is for the shorter ones.
    for (const { prefix, inner, outer } of NAT64_CASES.slice(0, 5)) {
      for (const byte of [0x01, 0xff]) {
        assert.equal(isPrivateOrReservedAddress(withByte8(inner, byte), prefixes(prefix)), true, withByte8(inner, byte));
        assert.equal(isPrivateOrReservedAddress(withByte8(outer, byte), prefixes(prefix)), false, withByte8(outer, byte));
      }
    }
  });

  it("ignores what follows the IPv4 address", () => {
    const named = prefixes("2600:db8::/32");
    assert.equal(isPrivateOrReservedAddress("2600:db8:a01:203:0:808:404:1", named), true);
    assert.equal(isPrivateOrReservedAddress("2600:db8:808:404:0:a01:203:1", named), false);
  });

  it("looks at every prefix named", () => {
    const named = prefixes("2600:db8:122:344::/96", "2a00:1234::/32");
    for (const ip of ["2600:db8:122:344::192.168.0.1", "2a00:1234:7f00:1::"]) assert.equal(isPrivateOrReservedAddress(ip, named), true, ip);
    for (const ip of ["2600:db8:122:344::8.8.8.8", "2a00:1234:808:808::", "2600:db8:122:345::192.168.0.1"]) assert.equal(isPrivateOrReservedAddress(ip, named), false, ip);
  });

  it("adds to the other rules and lifts none of them", () => {
    const named = prefixes("fd00::/32", "64:ff9b:1::/48", "64:ff9b::/96", "::/96", "2001:db8::/32");
    for (const ip of ["fd00:0:808:808::", "64:ff9b:1:808:8:800::", "64:ff9b::10.0.0.1", "::ffff:127.0.0.1", "::1", "2001:db8:808:808::", "10.0.0.1", "not:an:address"]) {
      assert.equal(isPrivateOrReservedAddress(ip, named), true, ip);
    }
    for (const ip of ["64:ff9b::8.8.8.8", "8.8.8.8", "2606:4700::1111"]) assert.equal(isPrivateOrReservedAddress(ip, named), false, ip);
  });

  it("reads a prefix in any spelling, and nothing that is not one", () => {
    assert.deepEqual(parseNat64Prefix("2600:DB8:0:0:0:0:0:0/32"), [0x26, 0x00, 0x0d, 0xb8]);
    for (const raw of [
      "", "2600:db8::", "2600:db8::/", "2600:db8::/33", "2600:db8::/0", "2600:db8::/128", "2600:db8::/032", "2600:db8::/3 2", " 2600:db8::/32",
      "2600:db8::%eth0/32", "[2600:db8::]/32", "2600:db8::1/96", "2600:db8:1::/32", "2600:db8::g/96", "10.0.0.0/32",
    ]) {
      assert.equal(parseNat64Prefix(raw), null, raw);
    }
  });
});

describe("internal host names", () => {
  it("refuses dotless names and private suffixes, trailing dots stripped", () => {
    for (const host of ["localhost", "localhost.", "metadata", "", "printer.local", "db.internal", "x.home.arpa", "a.localhost", "LOCALHOST..", "Printer.Local"]) {
      assert.equal(isInternalHostname(host), true, host);
    }
    for (const host of ["client.example.com", "example.com.", "local.example.com"]) assert.equal(isInternalHostname(host), false, host);
  });
});

describe("resolvePublicAddresses", () => {
  it("refuses an internal name without asking the resolver", async () => {
    let asked = 0;
    const result = await resolvePublicAddresses("metadata", async () => {
      asked += 1;
      return [];
    });
    assert.deepEqual(result, { ok: false, reason: "blocked" });
    assert.equal(asked, 0);
  });

  it("refuses a name when ANY of its addresses is private", async () => {
    const result = await resolvePublicAddresses("client.example.com", async () => [
      { address: "93.184.215.14", family: 4 },
      { address: "10.0.0.5", family: 4 },
    ]);
    assert.deepEqual(result, { ok: false, reason: "blocked" });
  });

  it("judges the answer by the NAT64 prefixes it is given", async () => {
    const answer = (address: string) => async () => [{ address, family: 6 }];
    const named = prefixes("2600:db8:122:344::/96");
    const inner = "2600:db8:122:344::10.1.2.3";
    assert.deepEqual(await resolvePublicAddresses("client.example.com", answer(inner), named), { ok: false, reason: "blocked" });
    assert.deepEqual(await resolvePublicAddresses("client.example.com", answer(inner)), { ok: true, addresses: [{ address: inner, family: 6 }] });
    const outer = "2600:db8:122:344::8.8.4.4";
    assert.deepEqual(await resolvePublicAddresses("client.example.com", answer(outer), named), { ok: true, addresses: [{ address: outer, family: 6 }] });
  });

  it("answers unresolvable for no addresses or a resolver that throws", async () => {
    assert.deepEqual(await resolvePublicAddresses("client.example.com", async () => []), { ok: false, reason: "unresolvable" });
    const thrown = await resolvePublicAddresses("client.example.com", async () => {
      throw new Error("ENOTFOUND");
    });
    assert.deepEqual(thrown, { ok: false, reason: "unresolvable" });
  });

  it("returns the checked addresses, copied", async () => {
    const result = await resolvePublicAddresses("client.example.com", async () => [
      { address: "2606:4700::1111", family: 6, extra: true } as never,
    ]);
    assert.deepEqual(result, { ok: true, addresses: [{ address: "2606:4700::1111", family: 6 }] });
  });

  it("the system resolver answers every address (localhost comes from the hosts file)", async () => {
    const addresses = await systemResolver("localhost");
    assert.ok(addresses.length >= 1);
    assert.ok(addresses.every((a) => isPrivateOrReservedAddress(a.address)));
  });
});
