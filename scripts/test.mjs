#!/usr/bin/env node
/**
 * Accuracy tests for the FiberHome credential generators.
 *
 * Run with:  npm test
 *
 * Uses only Node's built-in modules so the tests add no dependencies.
 */

import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import {
  DEFAULT_ADMIN_CREDENTIAL,
  RP4423_CHARACTER_SETS,
  RP4423_SUPERADMIN_USERNAME,
  formatMacInput,
  generateRp4423AdminPassword,
  generateWifiPasswordFromSsid,
  md5Hex,
  normalizeMac,
} from "../src/lib/fiberhome.js";

let passed = 0;
const failures = [];

function test(name, fn) {
  try {
    fn();
    passed += 1;
    console.log(`  ok  ${name}`);
  } catch (error) {
    failures.push({ name, error });
    console.error(`FAIL  ${name}`);
    console.error(`      ${error.message}`);
  }
}

function nodeMd5(input) {
  return createHash("md5").update(input, "utf8").digest("hex");
}

/**
 * Independent reference implementation, written line-for-line from the
 * published Python generator (numberonedz/Fiberhome-HG6145F1-DZA-Web-Admin-Pass)
 * so it can be cross-checked against src/lib/fiberhome.js.
 */
function referenceRp4423(mac) {
  assert.match(mac, /^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/);
  const digest = nodeMd5(mac.toUpperCase() + "AEJLY");
  const vals = [...digest.slice(0, 20)].map((c) => parseInt(c, 16));
  const UPPER = "ACDFGHJMNPRSTUWXY";
  const LOWER = "abcdfghjkmpstuwxy";
  const DIGIT = "2345679";
  const SYMBOL = "!@$&%";
  const password = new Array(16);

  for (let i = 0; i < 16; i += 1) {
    const v = vals[i];
    const t = v % 4;
    if (t === 0) password[i] = UPPER[(v * 2) % 17];
    else if (t === 1) password[i] = LOWER[(v * 2 + 1) % 17];
    else if (t === 2) password[i] = DIGIT[6 - (v % 7)];
    else password[i] = SYMBOL[4 - (v % 5)];
  }

  let p0 = (vals[16] + 1) % 16;
  let p1 = (vals[17] + 1) % 16;
  while (p1 === p0) p1 = (p1 + 1) % 16;
  let p2 = (vals[18] + 1) % 16;
  while (p2 === p0 || p2 === p1) p2 = (p2 + 1) % 16;
  let p3 = (vals[19] + 1) % 16;
  while (p3 === p0 || p3 === p1 || p3 === p2) p3 = (p3 + 1) % 16;

  password[p0] = UPPER[(vals[16] * 2) % 17];
  password[p1] = LOWER[(vals[17] * 2 + 1) % 17];
  password[p2] = DIGIT[6 - (vals[18] % 7)];
  password[p3] = SYMBOL[4 - (vals[19] % 5)];

  return password.join("");
}

console.log("\nMD5 implementation vs Node crypto");
test("known RFC 1321 vectors", () => {
  const vectors = [
    ["", "d41d8cd98f00b204e9800998ecf8427e"],
    ["a", "0cc175b9c0f1b6a831c399e269772661"],
    ["abc", "900150983cd24fb0d6963f7d28e17f72"],
    ["message digest", "f96b697d7cb7938d525a2f31aaf161d0"],
    ["abcdefghijklmnopqrstuvwxyz", "c3fcd3d76192e4007dfb496cca67e13b"],
    [
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
      "d174ab98d277d9f5a5611c2c9f419d9f",
    ],
    [
      "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
      "57edf4a22be3c955ac49da2e2107b67a",
    ],
  ];
  for (const [input, expected] of vectors) {
    assert.equal(md5Hex(input), expected, `MD5(${JSON.stringify(input)})`);
  }
});

test("matches Node crypto across block-boundary lengths (0..200 bytes)", () => {
  for (let len = 0; len <= 200; len += 1) {
    for (const fill of ["a", "Z", "0"]) {
      const input = fill.repeat(len);
      assert.equal(md5Hex(input), nodeMd5(input), `length ${len}`);
    }
  }
});

test("matches Node crypto for random ASCII and multi-byte input", () => {
  for (let i = 0; i < 250; i += 1) {
    const ascii = randomBytes(i % 73).toString("latin1").replace(/[^\x20-\x7e]/g, "x");
    assert.equal(md5Hex(ascii), nodeMd5(ascii));
  }
  for (const input of ["café", "wlan—päss", "日本語", "🔐router", "ß".repeat(40)]) {
    assert.equal(md5Hex(input), nodeMd5(input), JSON.stringify(input));
  }
});

console.log("\nRP4423 admin password (CVE-2026-37752)");
test("devices verified in the investigation", () => {
  assert.equal(
    generateRp4423AdminPassword("BC:46:32:4A:94:30").password,
    "@2AcANs&$Mpc4pdS",
  );
  assert.equal(
    generateRp4423AdminPassword("BC:46:32:4A:94:33").password,
    "d95Gc&s6MaMd&YMd",
  );
  assert.equal(RP4423_SUPERADMIN_USERNAME, "superadmin");
});

test("matches the independent reference implementation for 1,000 random MACs", () => {
  const sets = Object.values(RP4423_CHARACTER_SETS);
  for (let i = 0; i < 1000; i += 1) {
    const hex = randomBytes(6).toString("hex").toUpperCase();
    const mac = hex.match(/.{2}/g).join(":");
    const result = generateRp4423AdminPassword(mac);
    const expected = referenceRp4423(mac);

    assert.equal(result.password, expected, `MAC ${mac}`);
    assert.equal(result.username, "admin");
    assert.equal(result.normalizedMac, mac);
    assert.equal(result.digest, nodeMd5(mac + "AEJLY"));
    assert.equal(result.password.length, 16, `length for ${mac}`);
    assert.match(
      result.password,
      /^[ACDFGHJMNPRSTUWXYabcdfghjkmpstuwxy2345679!@$&%]{16}$/,
      `alphabet for ${mac}`,
    );

    // Every generated password must contain all four character classes.
    for (const set of sets) {
      assert.ok(
        [...result.password].some((ch) => set.includes(ch)),
        `missing class ${set} for ${mac} -> ${result.password}`,
      );
    }
  }
});

test("digest depends on uppercase MAC regardless of input formatting", () => {
  const canonical = generateRp4423AdminPassword("BC:46:32:4A:94:30").password;
  for (const variant of [
    "bc:46:32:4a:94:30",
    "bc-46-32-4a-94-30",
    "bc46324a9430",
    "  BC:46:32:4A:94:30  ",
    "BC.46.32.4A.94.30",
  ]) {
    assert.equal(generateRp4423AdminPassword(variant).password, canonical, variant);
  }
});

test("rejects invalid MAC input", () => {
  for (const bad of [
    "",
    "   ",
    "BC:46:32:4A:94",
    "BC:46:32:4A:94:30:11",
    "BC:46:32:4A:94:GG",
    "not a mac",
    "BC46324A943",
    "BC46324A94300",
    null,
    undefined,
    123456789012,
  ]) {
    assert.equal(generateRp4423AdminPassword(bad), null, JSON.stringify(bad));
  }
});

console.log("\nMAC helpers");
test("normalizeMac canonicalizes separators and case", () => {
  assert.equal(normalizeMac("bc-46-32-4a-94-30"), "BC:46:32:4A:94:30");
  assert.equal(normalizeMac("bc46324a9430"), "BC:46:32:4A:94:30");
  assert.equal(normalizeMac(" BC.46.32.4A.94.30 "), "BC:46:32:4A:94:30");
  assert.equal(normalizeMac("BC 46 32 4A 94 30"), "BC:46:32:4A:94:30");
  assert.equal(normalizeMac("12:34:56:78:9a:bc"), "12:34:56:78:9A:BC");
  assert.equal(normalizeMac("BC:46:32:4A:94"), null);
});

test("formatMacInput formats progressively while typing", () => {
  assert.equal(formatMacInput(""), "");
  assert.equal(formatMacInput("b"), "B");
  assert.equal(formatMacInput("bc4"), "BC:4");
  assert.equal(formatMacInput("bc46"), "BC:46");
  assert.equal(formatMacInput("bc-46-32-4a-94-30"), "BC:46:32:4A:94:30");
  assert.equal(formatMacInput("bc46324a9430"), "BC:46:32:4A:94:30");
  assert.equal(formatMacInput("zzbc46324a9430ffff"), "BC:46:32:4A:94:30");
});

console.log("\nDefault admin credential");
test("static FiberHome default", () => {
  assert.deepEqual(DEFAULT_ADMIN_CREDENTIAL, {
    username: "admin",
    password: "%0|F?H@f!berhO3e",
  });
  // Character-level sanity: second char is digit zero, then capital O before 3.
  assert.equal(DEFAULT_ADMIN_CREDENTIAL.password.length, 16);
  assert.equal(DEFAULT_ADMIN_CREDENTIAL.password[1], "0");
  assert.equal(DEFAULT_ADMIN_CREDENTIAL.password.slice(13), "O3e");
});

console.log("\nWi-Fi password from fh_ SSID (CVE-2025-63353)");
test("published and verified vectors", () => {
  const a = generateWifiPasswordFromSsid("fh_a1f9d1");
  assert.equal(a.ok, true);
  assert.equal(a.password, "wlan5e062e");
  assert.equal(a.hexA, "a1f9d1");
  assert.equal(a.hexB, "5e062e");
  assert.equal(a.has5gSuffix, false);

  const b = generateWifiPasswordFromSsid("fh_e12540_5G");
  assert.equal(b.ok, true);
  assert.equal(b.password, "wlan1edabf");
  assert.equal(b.hexA, "e12540");
  assert.equal(b.hexB, "1edabf");
  assert.equal(b.has5gSuffix, true);
  assert.equal(b.normalizedSsid, "fh_e12540_5G");
});

test("_5G / _5g suffix is ignored, case-insensitive", () => {
  for (const ssid of [
    "fh_e12540_5g",
    "fh_E12540_5G",
    "fh_E12540_5g",
    "  fh_e12540_5G  ",
  ]) {
    const result = generateWifiPasswordFromSsid(ssid);
    assert.equal(result.ok, true, ssid);
    assert.equal(result.password, "wlan1edabf", ssid);
  }
});

test("uppercase hex digits are accepted and normalized", () => {
  const result = generateWifiPasswordFromSsid("fh_A1F9D1");
  assert.equal(result.ok, true);
  assert.equal(result.password, "wlan5e062e");
  assert.equal(result.hexA, "a1f9d1");
  assert.equal(result.normalizedSsid, "fh_a1f9d1");

  // Surrounding whitespace from copy/paste is tolerated.
  const padded = generateWifiPasswordFromSsid("  fh_123456 ");
  assert.equal(padded.ok, true);
  assert.equal(padded.password, "wlanedcba9");
});

test("zero-padding and complement arithmetic at boundaries", () => {
  const cases = [
    ["fh_ffffff", "wlan000000"],
    ["fh_000000", "wlanffffff"],
    ["fh_000001", "wlanfffffe"],
    ["fh_fffffe", "wlan000001"],
    ["fh_800000", "wlan7fffff"],
    ["fh_7fffff", "wlan800000"],
    ["fh_00ffff", "wlanff0000"],
  ];
  for (const [ssid, expected] of cases) {
    const result = generateWifiPasswordFromSsid(ssid);
    assert.equal(result.ok, true, ssid);
    assert.equal(result.password, expected, ssid);
  }
});

test("matches complement formula for 1,000 random SSIDs", () => {
  for (let i = 0; i < 1000; i += 1) {
    const hex = randomBytes(3).toString("hex");
    const ssid = `fh_${hex}`;
    const expected = "wlan" + (0xffffff ^ parseInt(hex, 16)).toString(16).padStart(6, "0");
    const result = generateWifiPasswordFromSsid(ssid);
    assert.equal(result.ok, true, ssid);
    assert.equal(result.password, expected, ssid);
    assert.equal(result.password.length, 10, ssid);
    assert.match(result.password, /^wlan[0-9a-f]{6}$/, ssid);
  }
});

test("rejects invalid SSIDs with a helpful error", () => {
  for (const bad of [
    "fh_",
    "fh_12345",
    "fh_1234567",
    "fh_12345g",
    "fh_12345z",
    "fh-123456",
    "FH_123456",
    "Fh_123456",
    "my_fh_123456",
    "fh_123456_5G_extra",
    "fh_123456_",
    "fh_123456_6G",
    "home_wifi",
  ]) {
    const result = generateWifiPasswordFromSsid(bad);
    assert.equal(result.ok, false, JSON.stringify(bad));
    assert.match(result.error, /fh_XXXXXX/, JSON.stringify(bad));
  }
});

test("empty input returns a silent empty-state result", () => {
  for (const empty of ["", "   ", null, undefined]) {
    const result = generateWifiPasswordFromSsid(empty);
    assert.equal(result.ok, false);
    assert.equal(result.error, "");
  }
});

console.log(`\n${passed} passed, ${failures.length} failed\n`);
if (failures.length > 0) process.exit(1);
