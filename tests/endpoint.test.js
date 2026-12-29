import assert from "node:assert/strict";
import dns from "node:dns";
import { after, before, beforeEach, mock, test } from "node:test";

import express from "express";

import CommentsEndpoint from "../index.js";
import { checkSignInLimit } from "../lib/storage/sessions.js";
import { openDatabase } from "./support/database.js";

// The plug-in’s own routes, on a real server and a real database. Only the
// visitor’s website is a stand-in.

const me = "https://website.example/";
const post = "https://website.example/notes/1/";
const visitor = "https://visitor.example/";
const realFetch = globalThis.fetch;

let database;
let close;
let collections;
let server;
let base;
let isOwner;
let visitorPage;

before(async () => {
  ({ database, close } = await openDatabase());
  mock.method(dns.promises, "lookup", async () => [
    { address: "93.184.215.14", family: 4 },
  ]);
  mock.method(globalThis, "fetch", async (url, options = {}) => {
    if (String(url).startsWith(base)) return realFetch(url, options);
    return options.method === "POST"
      ? Response.json({ me: visitor })
      : new Response(visitorPage, { headers: { "content-type": "text/html" } });
  });

  const endpoint = new CommentsEndpoint({
    owner: { name: "Ada", photo: "https://website.example/ada.jpg" },
    rateLimit: { perHour: 3, perDay: 20 },
  });
  collections = new Map();
  const application = {};
  endpoint.init({
    addCollection: (name, indexes) =>
      collections.set(name, database.collection(name)) && indexes,
    addEndpoint() {},
    config: { application },
  });

  const app = express();
  app.use(express.json(), express.urlencoded({ extended: true }));
  app.use((request, response, next) => {
    request.session = isOwner ? { access_token: "token" } : {};
    request.app.locals.application = { ...application, collections, url: me };
    request.app.locals.publication = { me };
    response.render = (view, locals) => response.json(locals);
    next();
  });
  app.use("/comments", endpoint.routesPublic, endpoint.routes);
  server = app.listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  server.close();
  await close();
});

beforeEach(async () => {
  isOwner = false;
  visitorPage = `<a class="h-card" href="/"><img class="u-photo" src="/v.jpg">Vera</a>`;
  for (const collection of collections.values()) await collection.deleteMany({});
});

/**
 * Send a request
 * @param {string} path - Path below `/comments`
 * @param {object} [body] - Body to post as JSON
 * @param {string} [cookie] - Cookies
 * @returns {Promise<Response>} Response
 */
const send = (path, body, cookie = "") =>
  fetch(`${base}/comments${path}`, {
    redirect: "manual",
    method: body ? "POST" : "GET",
    headers: { cookie, ...(body && { "content-type": "application/json" }) },
    body: body && JSON.stringify(body),
  });

const cookies = (response) =>
  response.headers
    .getSetCookie()
    .map((value) => value.split(";")[0])
    .join("; ");

const startSignIn = async () => {
  const response = await send("/api/auth", {
    me: "visitor.example",
    returnUrl: "/notes/1/?a=b#comments",
  });
  const { authUrl } = await response.json();
  return { url: new URL(authUrl), cookie: cookies(response) };
};

const signIn = async () => {
  const { url, cookie } = await startSignIn();
  const state = url.searchParams.get("state");
  const response = await send(
    `/auth/callback?code=abc&state=${state}`,
    undefined,
    cookie,
  );
  assert.equal(response.headers.get("location"), "/notes/1/?a=b#comments");
  return cookies(response);
};

const user = async (cookie) =>
  (await (await send("/api/session", undefined, cookie)).json()).user;

const list = async (query = `?target=${encodeURIComponent(post)}`) =>
  (await (await send(`/api/comments${query}`)).json()).children;

test("a visitor signs in, comments, and signs out", async () => {
  const { url } = await startSignIn();
  assert.equal(
    url.searchParams.get("redirect_uri"),
    "https://website.example/comments/auth/callback",
  );

  const cookie = await signIn();
  assert.deepEqual(await user(cookie), {
    url: visitor,
    name: "Vera",
    photo: "https://visitor.example/v.jpg",
  });

  const response = await send(
    "/api/submit",
    { target: `${post}#comments`, content: "**Hi** <script>" },
    cookie,
  );
  assert.equal(response.status, 201);
  const [comment] = await list();
  assert.equal(comment["comment-target"], post);
  assert.equal(
    comment.content.html,
    "<p><strong>Hi</strong> &lt;script&gt;</p>",
  );
  assert.ok(comment._id);

  const out = await send("/api/sign-out", {}, cookie);
  assert.equal(out.status, 200);
  assert.match(out.headers.getSetCookie().join(), /comment_session=;/);
  assert.equal(await user(cookie), null, "the cookie is no longer accepted");
});

test("a sign-in ends after two hours, and old ones are deleted", async () => {
  const sessions = collections.get("comment_sessions");
  const cookie = await signIn();
  await sessions.updateOne(
    { authenticated: true },
    { $set: { expires_at: new Date(Date.now() - 1000).toISOString() } },
  );
  // As stored before 1.5.0, with no end
  await sessions.insertOne({
    session_id: "old",
    authenticated: true,
    user: { url: visitor },
  });

  assert.equal(await user(cookie), null);
  assert.equal(await user("comment_session=old"), null);
  assert.equal(
    (await send("/api/submit", { target: post, content: "Hi" }, cookie)).status,
    401,
  );

  await startSignIn();
  assert.equal(await sessions.countDocuments({}), 1);
});

test("sign-ins are limited by address", async () => {
  const application = { collections };
  for (let index = 0; index < 20; index++) {
    assert.equal(await checkSignInLimit(application, "ip"), true);
    await collections.get("comment_sessions").insertOne({
      ip_hash: "ip",
      expires_at: new Date(Date.now() + 7_200_000).toISOString(),
    });
  }
  assert.equal(await checkSignInLimit(application, "ip"), false);
  assert.equal(await checkSignInLimit(application, "other"), true);
});

test("a failed sign-in returns to the page it started from", async () => {
  const { url, cookie } = await startSignIn();
  const state = url.searchParams.get("state");
  const back = async (query, sent) =>
    (await send(`/auth/callback?${query}`, undefined, sent)).headers.get(
      "location",
    );

  assert.equal(
    await back(`error=access_denied&state=${state}`, cookie),
    "/notes/1/?a=b&auth_error=access_denied#comments",
  );
  assert.equal(
    await back(`code=abc&state=${state}`),
    "/notes/1/?a=b&auth_error=invalid_state#comments",
  );
  assert.equal(
    await back("code=abc&state=unknown", cookie),
    "/?auth_error=invalid_state",
  );
  assert.equal(await back("state[$ne]=x&code=a", cookie), "/?auth_error=missing_params");
});

test("comments are only accepted for pages on this website", async () => {
  isOwner = true;
  for (const target of [
    "javascript:alert(1)",
    "https://elsewhere.example/",
    "https://website.example.evil.example/",
    "not a url",
    { $ne: 1 },
    "",
  ]) {
    const response = await send("/api/submit", { target, content: "Hi" });
    assert.equal(response.status, 400, JSON.stringify(target));
  }
  const response = await send("/api/submit", { target: post, content: ["Hi"] });
  assert.equal(response.status, 400);
  assert.equal(await collections.get("comments").countDocuments({}), 0);
});

test("a form on another website can’t post as the owner", async () => {
  isOwner = true;
  for (const path of ["submit", "reply", "auth", "sign-out"]) {
    for (const type of ["application/x-www-form-urlencoded", "text/plain"]) {
      const response = await fetch(`${base}/comments/api/${path}`, {
        method: "POST",
        headers: { "content-type": type },
        body: new URLSearchParams({ target: post, content: "Hi" }).toString(),
      });
      assert.equal(response.status, 415, `${path} ${type}`);
    }
  }
  assert.equal(await collections.get("comments").countDocuments({}), 0);
});

test("the owner replies, using the name and photo in options", async () => {
  const cookie = await signIn();
  await send("/api/submit", { target: post, content: "Hi" }, cookie);
  const [{ _id }] = await list();
  const reply = { parent_id: _id, target: post, content: "Hello" };

  assert.equal((await send("/api/reply", reply, cookie)).status, 401);

  isOwner = true;
  assert.equal((await send("/api/reply", reply)).status, 201);
  assert.equal(
    (await send("/api/reply", { ...reply, parent_id: "unknown" })).status,
    404,
  );

  const answer = (await list()).find((comment) => comment.parent_id);
  assert.equal(answer.parent_id, _id);
  assert.equal(answer.is_owner, true);
  assert.deepEqual(answer.author, {
    type: "card",
    name: "Ada",
    url: me,
    photo: "https://website.example/ada.jpg",
  });
});

test("comments stored by MongoDB before 1.5.0 can be answered", async (t) => {
  if (process.env.TEST_ADAPTER) return t.skip("MongoDB only");
  const comments = collections.get("comments");
  const { insertedId } = await comments.insertOne({
    target: post,
    status: "public",
    published: "2026-01-01T00:00:00.000Z",
    author: { url: visitor },
  });
  await comments.insertOne({
    target: post,
    status: "public",
    published: "2026-01-02T00:00:00.000Z",
    parent_id: insertedId,
    author: { url: me },
  });
  isOwner = true;
  await send("/api/reply", {
    parent_id: String(insertedId),
    target: post,
    content: "Hi",
  });

  const replies = (await list()).filter((comment) => comment.parent_id);
  assert.deepEqual(
    replies.map((comment) => comment.parent_id),
    [String(insertedId), String(insertedId)],
  );
  assert.equal((await send("/hide", { id: String(insertedId) })).status, 302);
  assert.equal((await list()).length, 2);
});

test("comments are paged, limited and moderated", async () => {
  const cookie = await signIn();
  const statuses = [];
  for (const content of ["1", "2", "3", "4"]) {
    const sent = await send("/api/submit", { target: post, content }, cookie);
    statuses.push(sent.status);
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  assert.deepEqual(statuses, [201, 201, 201, 429]);

  const text = (comments) => comments.map((comment) => comment.content.text);
  assert.deepEqual(text(await list("?limit=2")), ["3", "2"]);
  assert.deepEqual(text(await list("?limit=2&page=2")), ["1"]);
  assert.deepEqual(text(await list("?limit=-1&page=-1")), ["3"]);

  const [{ _id }] = await list();
  await send("/hide", { id: _id });
  assert.deepEqual(text(await list()), ["2", "1"]);

  const dashboard = await (await send("/")).json();
  assert.equal(dashboard.totalComments, 3);
  assert.equal(dashboard.hiddenComments, 1);
  assert.equal(dashboard.uniqueCommenters, 1);
  assert.equal(dashboard.thisWeek, 2);

  await send("/hide", { id: _id, action: "restore" });
  assert.equal((await list()).length, 3);
  await send("/purge", { id: _id });
  assert.equal((await list()).length, 2);
});

test("large and odd profiles are cut down", async () => {
  visitorPage = `<a class="h-card" href="/"><img class="u-photo" src="data:image/png;base64,${"A".repeat(5000)}">${"V".repeat(500)}</a>`;
  const { name, photo } = await user(await signIn());
  assert.equal(name.length, 100);
  assert.equal(photo, "");

  visitorPage = `<link rel="authorization_endpoint" href="https://visitor.example/auth"><p>${"x".repeat(5_000_000)}</p><a class="h-card" href="/">Vera</a>`;
  const { url } = await startSignIn();
  assert.equal(url.origin + url.pathname, "https://visitor.example/auth");
  assert.equal((await user(await signIn())).name, "visitor.example");
});

test("the script for other themes is public", async () => {
  const response = await send("/comments.js");
  assert.equal(response.status, 200);
  assert.match(response.headers.get("content-type"), /javascript/);
  assert.match(await response.text(), /data-comments/);
});

const block = async (domains, authors) => {
  collections.set("webmentionBlocklist", database.collection("webmentionBlocklist"));
  collections.set("webmentionBlockedAuthors", database.collection("webmentionBlockedAuthors"));
  if (domains.length > 0) await collections.get("webmentionBlocklist").insertMany(domains);
  if (authors.length > 0) await collections.get("webmentionBlockedAuthors").insertMany(authors);
};

for (const [name, domains, authors] of [
  ["A person", [], [{ url: "https://visitor.example" }]],
  ["A domain", [{ domain: "visitor.example", status: "blocked", blockedAt: "2026-01-01T00:00:00.000Z" }], []],
]) {
  test(`${name} blocked in webmention-io or conversations can’t comment, until unblocked`, async () => {
    const cookie = await signIn();
    const comment = { target: post, content: "Hi" };
    await send("/api/submit", comment, cookie);
    const [{ _id }] = await list();
    isOwner = true;
    await send("/api/reply", { parent_id: _id, target: post, content: "Hello" });
    isOwner = false;
    assert.equal((await list()).length, 2);

    await block(domains, authors);
    assert.equal((await send("/api/submit", comment, cookie)).status, 403);
    assert.deepEqual(await list(), [], "nor what they wrote before, nor the answer to it");
    assert.deepEqual(await list(""), []);
    isOwner = true;
    const { comments } = await (await send("/")).json();
    assert.deepEqual(comments.map(({ blocked }) => blocked), [false, true]);
    isOwner = false;

    await collections.get("webmentionBlocklist").deleteMany({});
    await collections.get("webmentionBlockedAuthors").deleteMany({});
    assert.equal((await list()).length, 2);
  });
}

test("a domain in quarantine keeps the comments it had", async () => {
  const cookie = await signIn();
  await send("/api/submit", { target: post, content: "Before" }, cookie);
  await block([{ domain: "visitor.example", status: "quarantined", blockedAt: new Date(Date.now() + 5).toISOString() }], []);
  await new Promise((resolve) => setTimeout(resolve, 10));
  assert.equal((await send("/api/submit", { target: post, content: "After" }, cookie)).status, 403);
  assert.deepEqual((await list()).map(({ content }) => content.text), ["Before"]);
});

test("blocked comments don’t shorten a page, and the owner is never blocked", async () => {
  await collections.get("comments").insertMany(
    ["visitor", "a", "visitor", "b"].map((host, index) => ({
      _id: `c${index}`, target: post, author: { url: `https://${host}.example/` }, status: "public",
      content: { text: host, html: host }, published: `2026-01-0${index + 1}T00:00:00.000Z`,
    })),
  );
  await block([{ domain: "visitor.example" }, { domain: "website.example" }], []);
  assert.equal((await list("?limit=2")).length, 2);
  isOwner = true;
  assert.equal((await send("/api/submit", { target: post, content: "Mine" })).status, 201);
  assert.equal((await list("?limit=9")).length, 3);
});
