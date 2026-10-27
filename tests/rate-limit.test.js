import { test } from "node:test";
import assert from "node:assert/strict";
import { checkRateLimit, insertComment } from "../lib/storage/comment-items.js";
import { fakeCollection } from "./fake-collection.js";

// The limit used to count only author.url, which is whatever `me` the
// visitor's own authorization server returns. One attacker domain minted
// /alias-1…N as distinct identities, each with a fresh allowance. The limit
// must also count what the attacker does not choose freely: the client IP
// (as its hash) and the profile URL's host.

const limits = { perHour: 5, perDay: 20 };
const now = () => new Date().toISOString();

const appWith = (docs) => {
  const comments = fakeCollection(docs);
  return { collections: new Map([["comments", comments]]), comments };
};

const comment = (url, ip_hash) => ({
  author: { url },
  author_host: new URL(url).hostname,
  ip_hash,
  published: now(),
});

test("still limits a single author URL", async () => {
  const application = appWith(
    Array.from({ length: 5 }, (_, i) => comment("https://visitor.example/", `ip${i}`)),
  );
  const result = await checkRateLimit(
    application,
    { authorUrl: "https://visitor.example/", ipHash: "fresh" },
    limits,
  );
  assert.equal(result.allowed, false);
});

test("limits one IP posting under many profile URLs", async () => {
  const application = appWith(
    Array.from({ length: 5 }, (_, i) => comment(`https://host${i}.example/`, "same-ip")),
  );
  const result = await checkRateLimit(
    application,
    { authorUrl: "https://new-alias.example/", ipHash: "same-ip" },
    limits,
  );
  assert.equal(result.allowed, false, "a new alias from the same IP is not a new allowance");
});

test("limits one domain minting many profile paths from many IPs", async () => {
  const application = appWith(
    Array.from({ length: 5 }, (_, i) =>
      comment(`https://attacker.example/alias-${i}`, `ip${i}`),
    ),
  );
  const result = await checkRateLimit(
    application,
    { authorUrl: "https://attacker.example/alias-99", ipHash: "another-ip" },
    limits,
  );
  assert.equal(result.allowed, false, "a new path on the same host is not a new allowance");
});

test("allows an unrelated visitor", async () => {
  const application = appWith(
    Array.from({ length: 5 }, (_, i) =>
      comment(`https://attacker.example/alias-${i}`, "attacker-ip"),
    ),
  );
  const result = await checkRateLimit(
    application,
    { authorUrl: "https://visitor.example/", ipHash: "visitor-ip" },
    limits,
  );
  assert.equal(result.allowed, true);
});

test("insertComment records the author host the limit counts", async () => {
  const application = appWith([]);
  await insertComment(application, {
    target: "https://site.example/post",
    author: { url: "https://Attacker.example/alias-1" },
    ip_hash: "abc",
  });
  assert.equal(application.comments.docs[0].author_host, "attacker.example");
});
