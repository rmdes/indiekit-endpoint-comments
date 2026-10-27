import { test, mock, afterEach } from "node:test";
import assert from "node:assert/strict";
import dns from "node:dns";
import { isPrivateIP, safeFetch } from "../lib/auth/indieauth.js";

// The string guard trusts any domain name, so `127.0.0.1.nip.io` or a name the
// attacker points at 169.254.169.254 walked straight through it. safeFetch
// must resolve the name and refuse it when any address is internal. DNS is
// stubbed so these prove the check, not the network.

afterEach(() => mock.restoreAll());

const resolveTo = (table) =>
  mock.method(dns.promises, "lookup", async (hostname) => {
    if (!(hostname in table)) throw new Error(`ENOTFOUND ${hostname}`);
    return table[hostname].map((address) => ({
      address,
      family: address.includes(":") ? 6 : 4,
    }));
  });

const okFetch = (seen) => async (url) => {
  seen.push(url);
  return new Response("<html><body><p>ok</p></body></html>", { status: 200 });
};

test("isPrivateIP covers loopback, private, reserved and mapped ranges", () => {
  for (const ip of [
    "0.0.0.0",
    "10.1.2.3",
    "100.64.0.1",
    "100.127.255.255",
    "127.0.0.1",
    "169.254.169.254",
    "172.16.0.1",
    "172.31.255.255",
    "192.0.0.8",
    "192.168.1.1",
    "198.18.0.1",
    "198.19.255.255",
    "224.0.0.1",
    "240.0.0.1",
    "255.255.255.255",
    "::",
    "::1",
    "fc00::1",
    "fd12:3456::1",
    "fe80::1",
    "febf::1",
    "::ffff:127.0.0.1",
    "::ffff:7f00:1",
    "::ffff:a9fe:a9fe",
  ]) {
    assert.equal(isPrivateIP(ip), true, ip);
  }
  for (const ip of [
    "1.1.1.1",
    "93.184.215.14",
    "100.63.255.255",
    "100.128.0.0",
    "172.15.0.1",
    "172.32.0.1",
    "198.17.0.1",
    "198.20.0.1",
    "2606:4700::1111",
    "::ffff:8.8.8.8",
  ]) {
    assert.equal(isPrivateIP(ip), false, ip);
  }
});

test("safeFetch refuses a domain name that resolves to loopback", async () => {
  resolveTo({ "127.0.0.1.nip.io": ["127.0.0.1"] });
  const seen = [];
  await assert.rejects(
    () => safeFetch("https://127.0.0.1.nip.io/", {}, okFetch(seen)),
    /blocked host/i,
  );
  assert.deepEqual(seen, [], "the internal address must never be contacted");
});

test("safeFetch refuses a name with any internal address among public ones", async () => {
  resolveTo({ "mixed.example": ["93.184.215.14", "169.254.169.254"] });
  const seen = [];
  await assert.rejects(
    () => safeFetch("https://mixed.example/", {}, okFetch(seen)),
    /blocked host/i,
  );
  assert.deepEqual(seen, []);
});

test("safeFetch refuses an IPv4-mapped IPv6 answer", async () => {
  resolveTo({ "mapped.example": ["::ffff:7f00:1"] });
  const seen = [];
  await assert.rejects(
    () => safeFetch("https://mapped.example/", {}, okFetch(seen)),
    /blocked host/i,
  );
  assert.deepEqual(seen, []);
});

test("safeFetch refuses a name that does not resolve", async () => {
  resolveTo({});
  const seen = [];
  await assert.rejects(
    () => safeFetch("https://nowhere.example/", {}, okFetch(seen)),
    /blocked host/i,
  );
  assert.deepEqual(seen, []);
});

test("safeFetch resolves every redirect hop, not only the first", async () => {
  resolveTo({
    "visitor.example": ["93.184.215.14"],
    "metadata.attacker.example": ["169.254.169.254"],
  });
  const seen = [];
  const fakeFetch = async (url) => {
    seen.push(url);
    return new Response(null, {
      status: 302,
      headers: { location: "http://metadata.attacker.example/latest/meta-data/" },
    });
  };
  await assert.rejects(
    () => safeFetch("https://visitor.example/", {}, fakeFetch),
    /blocked host/i,
  );
  assert.deepEqual(seen, ["https://visitor.example/"]);
});

test("safeFetch fetches a name that resolves only to public addresses", async () => {
  resolveTo({ "visitor.example": ["93.184.215.14", "2606:4700::1111"] });
  const seen = [];
  const { response } = await safeFetch("https://visitor.example/", {}, okFetch(seen));
  assert.equal(response.status, 200);
  assert.deepEqual(seen, ["https://visitor.example/"]);
});
