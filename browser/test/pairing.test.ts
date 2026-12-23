import { test } from "node:test";
import assert from "node:assert/strict";
import { browserName, pairingCode, randomHex } from "../src/pairing.ts";

test("pairing code matches the core (browser::tests::KNOWN_CODE)", async () => {
  const code = await pairingCode("00".repeat(32));
  assert.equal(code.emojis.join(""), "🛵🎡🍇🧩🐸🧪🎉🐢🥑");
  assert.equal(code.letters, "HXZDE-PSFKR-YBNJN");
});

test("random values are hex of the asked length", () => {
  assert.match(randomHex(16), /^[0-9a-f]{32}$/);
  assert.notEqual(randomHex(32), randomHex(32));
});

test("browser names", () => {
  assert.equal(browserName("Mozilla/5.0 (X11; Linux x86_64; rv:150.0) Gecko/20100101 Firefox/150.0"), "Firefox");
  assert.equal(browserName("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"), "Chromium");
});
