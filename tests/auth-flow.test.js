import { test, mock, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import dns from "node:dns";
import { commentsController, safeReturnPath } from "../lib/controllers/comments.js";
import { fakeCollection } from "./fake-collection.js";

// Two flaws in the sign-in round trip:
// - Login CSRF: the callback trusted `state` alone, so a link minted by an
//   attacker signed the victim in as the attacker, could be replayed, and the
//   state itself became the session cookie.
// - Open redirect: `returnUrl` was stored and redirected to unchecked.
// DNS and fetch are stubbed: the IndieAuth server is a fake that accepts any
// code, which is exactly what an attacker-run server does.

afterEach(() => mock.restoreAll());

const sha256 = (value) => createHash("sha256").update(value).digest("hex");

function setup() {
  const sessions = fakeCollection();
  const application = {
    collections: new Map([["comment_sessions", sessions]]),
    url: "https://site.example",
    comments: { mountPath: "/comments" },
  };
  mock.method(dns.promises, "lookup", async () => [
    { address: "93.184.215.14", family: 4 },
  ]);
  const exchanges = [];
  mock.method(globalThis, "fetch", async (url, options = {}) => {
    if (options.method === "POST") {
      exchanges.push(url);
      return Response.json({ me: "https://visitor.example/" });
    }
    return new Response("<html><body><p>hi</p></body></html>", {
      status: 200,
      headers: { "content-type": "text/html" },
    });
  });
  return { application, sessions, exchanges };
}

function fakeResponse() {
  const res = { cookies: {}, cleared: [], statusCode: 200 };
  res.cookie = (name, value, options) => {
    res.cookies[name] = { value, options };
    return res;
  };
  res.clearCookie = (name) => {
    res.cleared.push(name);
    return res;
  };
  res.redirect = (url) => {
    res.redirected = url;
  };
  res.status = (code) => {
    res.statusCode = code;
    return res;
  };
  res.json = (body) => {
    res.body = body;
  };
  return res;
}

const request = (application, extra) => ({
  app: { locals: { application } },
  body: {},
  query: {},
  cookies: {},
  secure: true,
  ...extra,
});

async function start(application, returnUrl = "/2026/10/27/post/#comments") {
  const res = fakeResponse();
  await commentsController.startAuth(
    request(application, { body: { me: "https://visitor.example/", returnUrl } }),
    res,
  );
  const state = new URL(res.body.authUrl).searchParams.get("state");
  return { res, state, binding: res.cookies.comment_auth?.value };
}

async function callback(application, state, binding) {
  const res = fakeResponse();
  await commentsController.authCallback(
    request(application, {
      query: { code: "abc", state },
      cookies: binding ? { comment_auth: binding } : {},
    }),
    res,
  );
  return res;
}

test("safeReturnPath keeps same-site paths and refuses everything else", () => {
  for (const ok of ["/", "/2026/10/27/post/#comments", "/notes/?page=2"]) {
    assert.equal(safeReturnPath(ok), ok, ok);
  }
  for (const bad of [
    undefined,
    "",
    "https://evil.example/",
    "//evil.example/",
    "/\\evil.example/",
    "\\\\evil.example",
    "javascript:alert(1)",
    "evil.example",
    "/\t/evil.example",
    "/\n/evil.example",
    ["/"],
  ]) {
    assert.equal(safeReturnPath(bad), "/", JSON.stringify(bad));
  }
});

test("startAuth binds the flow to the browser with a cookie", async () => {
  const { application, sessions } = setup();
  const { res, state, binding } = await start(application);

  assert.ok(binding, "a comment_auth cookie is set");
  assert.notEqual(binding, state, "the binding is not the public state");
  assert.equal(res.cookies.comment_auth.options.httpOnly, true);
  assert.equal(res.cookies.comment_auth.options.sameSite, "lax");
  assert.equal(res.cookies.comment_auth.options.secure, true);

  const row = sessions.docs[0];
  assert.equal(row.binding_hash, sha256(binding), "only a hash is stored");
  assert.ok(!JSON.stringify(row).includes(binding));
});

test("startAuth stores only a same-site return path", async () => {
  const { application, sessions } = setup();
  await start(application, "https://evil.example/phish");
  await start(application, "//evil.example/phish");
  await start(application, "/2026/10/27/post/#comments");
  assert.deepEqual(
    sessions.docs.map((row) => row.return_url),
    ["/", "/", "/2026/10/27/post/#comments"],
  );
});

test("the callback refuses a state without the browser's binding cookie", async () => {
  const { application, exchanges } = setup();
  const { state } = await start(application);

  const res = await callback(application, state, undefined);
  assert.equal(
    res.redirected,
    "/2026/10/27/post/?auth_error=invalid_state#comments",
  );
  assert.equal(res.cookies.comment_session, undefined);
  assert.deepEqual(exchanges, [], "no code is exchanged for an unbound state");
});

test("the callback refuses a binding cookie from another flow", async () => {
  const { application, exchanges } = setup();
  const { state } = await start(application);
  const { binding: otherBinding } = await start(application);

  const res = await callback(application, state, otherBinding);
  assert.equal(
    res.redirected,
    "/2026/10/27/post/?auth_error=invalid_state#comments",
  );
  assert.deepEqual(exchanges, []);
});

test("a successful callback issues a fresh session id, not the state", async () => {
  const { application, sessions } = setup();
  const { state, binding } = await start(application);

  const res = await callback(application, state, binding);
  assert.equal(res.redirected, "/2026/10/27/post/#comments");
  const sessionId = res.cookies.comment_session?.value;
  assert.ok(sessionId, "a session cookie is set");
  assert.notEqual(sessionId, state);
  assert.ok(res.cleared.includes("comment_auth"), "the one-use binding is cleared");

  // The new id authenticates; the state, which travelled through the
  // authorization server and the browser history, does not
  const lookup = async (cookie) => {
    const out = fakeResponse();
    await commentsController.session(
      request(application, { cookies: { comment_session: cookie } }),
      out,
    );
    return out.body.user;
  };
  assert.equal((await lookup(sessionId))?.url, "https://visitor.example/");
  assert.equal(await lookup(state), null);
  assert.equal(sessions.docs[0].authenticated, true);
});

test("the callback cannot be replayed", async () => {
  const { application, exchanges } = setup();
  const { state, binding } = await start(application);

  await callback(application, state, binding);
  const replay = await callback(application, state, binding);
  assert.equal(
    replay.redirected,
    "/2026/10/27/post/?auth_error=invalid_state#comments",
  );
  assert.equal(replay.cookies.comment_session, undefined);
  assert.equal(exchanges.length, 1, "the code is exchanged once");
});

test("the callback re-checks a stored return URL before redirecting", async () => {
  // Rows written before this fix may still hold an absolute URL
  const { application, sessions } = setup();
  const { state, binding } = await start(application);
  sessions.docs[0].return_url = "https://evil.example/";

  const res = await callback(application, state, binding);
  assert.equal(res.redirected, "/");
});
