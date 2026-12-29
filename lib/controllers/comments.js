/**
 * Comments controller
 * Dashboard + JF2 API + auth + moderation
 * @module controllers/comments
 */

import { createHash } from "node:crypto";

import {
  insertComment,
  getComment,
  getComments,
  getAllComments,
  getCommentCount,
  getUniqueCommenterCount,
  hideComment,
  restoreComment,
  purgeComment,
  checkRateLimit,
} from "../storage/comment-items.js";
import { commentToJf2, commentsToJf2Feed } from "../transforms/jf2.js";
import {
  discoverEndpoints,
  issuerMatches,
  verifyProfileUrl,
  generatePKCE,
  generateState,
  buildAuthUrl,
  exchangeCode,
  fetchProfile,
  hashIP,
} from "../auth/indieauth.js";
import { getIsBlocked } from "../storage/blocks.js";
import { sanitizeComment } from "../middleware/sanitize.js";
import { getOwner, getPageUrl, getSiteUrl } from "../site.js";
import {
  SESSION_MAX_AGE,
  checkSignInLimit,
  createSession,
  findSession,
} from "../storage/sessions.js";

/** Cookie tying a sign-in flow to the browser that started it. */
const BINDING_COOKIE = "comment_auth";

/**
 * Hash a binding token, so the stored row cannot be replayed as the cookie
 * @param {string} token - Binding cookie value
 * @returns {string} Hex SHA-256
 */
function hashToken(token) {
  return createHash("sha256").update(token).digest("hex");
}

/**
 * Accept a post-sign-in destination only when it is a path on this site
 *
 * Express redirects to absolute and protocol-relative URLs alike, so an
 * unchecked value made the callback an open redirect off this domain. A single
 * leading `/` not followed by `/` or `\` (which browsers treat as `/`) is a
 * same-origin path; control characters and spaces are refused because browsers
 * strip some of them, which can turn `/\t/evil` into `//evil`.
 * @param {unknown} value - Visitor-supplied return URL
 * @returns {string} The path, or "/"
 */
export function safeReturnPath(value) {
  return typeof value === "string" && /^\/(?![/\\])[^\x00-\x20\x7f]*$/.test(value)
    ? value
    : "/";
}

/**
 * Add an error to the page a sign-in started from, for its theme to show
 * @param {string} [returnUrl] - Page the sign-in started from
 * @param {unknown} code - Error code
 * @returns {string} Path
 */
function errorPath(returnUrl, code) {
  const [path, ...hash] = safeReturnPath(returnUrl).split("#");
  const separator = path.includes("?") ? "&" : "?";
  const fragment = hash.length > 0 ? `#${hash.join("#")}` : "";
  return `${path}${separator}auth_error=${encodeURIComponent(code)}${fragment}`;
}

/**
 * Get the visitor signed in with their website
 * @param {object} request - Request
 * @returns {Promise<object|null>} Visitor
 */
async function getVisitor(request) {
  const sessionId = request.cookies?.comment_session;
  if (typeof sessionId !== "string") return null;

  const session = await findSession(request.app.locals.application, {
    session_id: sessionId,
    authenticated: true,
  });
  return session?.user || null;
}

/**
 * Only accept JSON
 *
 * A form on another website can post here with the owner’s cookies, but can’t
 * send JSON. Scripts can, but browsers ask first, and Indiekit doesn’t agree.
 */
function requireJson(request, response, next) {
  return /^application\/json\b/i.test(request.get("content-type") || "")
    ? next()
    : response.status(415).json({ error: "Send this request as JSON" });
}

/**
 * Admin dashboard
 * GET /comments
 */
async function dashboard(request, response) {
  const { application } = request.app.locals;

  try {
    const config = application.comments || {};

    // Stats
    const totalComments = await getCommentCount(application);
    const hiddenComments = await getCommentCount(application, {
      status: "deleted",
    });
    const uniqueCommenters = await getUniqueCommenterCount(application);

    // This week
    const oneWeekAgo = new Date(
      Date.now() - 7 * 24 * 60 * 60 * 1000,
    ).toISOString();
    const thisWeek = await getCommentCount(application, {
      published: { $gte: oneWeekAgo },
      status: "public",
    });

    // Filters
    const statusFilter = ["public", "deleted"].includes(request.query.status)
      ? request.query.status
      : "all";
    const targetFilter =
      typeof request.query.target === "string" ? request.query.target : null;

    // Pagination
    const page = Math.max(parseInt(request.query.page, 10) || 1, 1);
    const perPage = 20;

    // Get comments (admin sees all statuses)
    const queryOptions = { limit: perPage, page };
    if (statusFilter !== "all") queryOptions.status = statusFilter;
    if (targetFilter) queryOptions.target = targetFilter;

    const isBlocked = await getIsBlocked(application, getSiteUrl(request));
    const comments = (await getAllComments(application, queryOptions)).map(
      (comment) => ({ ...comment, blocked: isBlocked(comment) }),
    );

    // Total for pagination
    const filterQuery = {};
    if (statusFilter !== "all") filterQuery.status = statusFilter;
    const filteredTotal = await getCommentCount(application, filterQuery);
    const totalPages = Math.ceil(filteredTotal / perPage);

    response.render("comments", {
      title: response.__
        ? response.__("comments.title")
        : "Comments",
      config,
      totalComments,
      hiddenComments,
      uniqueCommenters,
      thisWeek,
      comments,
      statusFilter,
      targetFilter,
      page,
      totalPages,
      filteredTotal,
      baseUrl: config.mountPath || "/comments",
    });
  } catch (error) {
    console.error("[Comments] Dashboard error:", error.message);
    response.status(500).render("comments", {
      title: "Comments",
      error: error.message,
      totalComments: 0,
      hiddenComments: 0,
      uniqueCommenters: 0,
      thisWeek: 0,
      comments: [],
      statusFilter: "all",
      page: 1,
      totalPages: 1,
    });
  }
}

/**
 * JF2 API — get comments for a target
 * GET /comments/api/comments?target={url}&limit={n}
 */
async function apiComments(request, response) {
  const { application } = request.app.locals;

  try {
    const target =
      typeof request.query.target === "string" ? request.query.target : null;
    const limit = Math.min(
      Math.max(parseInt(request.query.limit, 10) || 50, 1),
      100,
    );
    const page = Math.max(parseInt(request.query.page, 10) || 1, 1);

    const isBlocked = await getIsBlocked(application, getSiteUrl(request));
    const comments = await getComments(application, target, {
      limit,
      page,
      isBlocked,
    });
    const feed = commentsToJf2Feed(comments);

    response.json(feed);
  } catch (error) {
    console.error("[Comments] API error:", error.message);
    response.status(500).json({ error: "Failed to fetch comments" });
  }
}

/**
 * Start IndieAuth flow
 * POST /comments/api/auth
 * Body: { me: "https://user.example.com" }
 */
async function startAuth(request, response) {
  const { application } = request.app.locals;

  try {
    const me = request.body.me;
    if (!me || typeof me !== "string") {
      return response.status(400).json({ error: "Missing 'me' URL" });
    }

    // Normalize URL
    let meUrl;
    try {
      meUrl = new URL(/^https?:\/\//i.test(me) ? me : `https://${me}`);
    } catch {
      return response.status(400).json({ error: "Invalid URL" });
    }

    const ipHash = hashIP(request.ip || "unknown");
    if (!(await checkSignInLimit(application, ipHash))) {
      return response
        .status(429)
        .json({ error: "Too many sign-ins. Please try again later." });
    }

    // Discover endpoints
    const endpoints = await discoverEndpoints(meUrl.href);

    // Generate PKCE and state
    const { verifier, challenge } = generatePKCE();
    const state = generateState();
    // `state` travels through the authorization server and the URL bar, so it
    // proves nothing about which browser returns with it. The binding cookie
    // does: without it a link minted by someone else signs this browser in as
    // them (login CSRF).
    const binding = generateState();

    // Store session data
    const siteUrl = getSiteUrl(request);
    const redirectUri = `${application.url.replace(/\/$/, "")}${application.comments?.mountPath || "/comments"}/auth/callback`;

    await createSession(application, {
      state,
      code_verifier: verifier,
      authorization_endpoint: endpoints.authorizationEndpoint,
      token_endpoint: endpoints.tokenEndpoint,
      // Present only when the server publishes metadata; drives the iss check
      ...(endpoints.issuer && { issuer: endpoints.issuer }),
      me: meUrl.href,
      redirect_uri: redirectUri,
      client_id: siteUrl,
      binding_hash: hashToken(binding),
      return_url: safeReturnPath(request.body.returnUrl),
      ip_hash: ipHash,
    });

    // Build auth URL
    const authUrl = buildAuthUrl({
      authorizationEndpoint: endpoints.authorizationEndpoint,
      clientId: siteUrl,
      redirectUri,
      state,
      codeChallenge: challenge,
      me: meUrl.href,
    });

    // Lax, not Strict: the callback is a top-level navigation arriving from
    // the authorization server's site, which Strict would strip the cookie from
    response.cookie(BINDING_COOKIE, binding, {
      httpOnly: true,
      secure: request.secure,
      sameSite: "lax",
      maxAge: SESSION_MAX_AGE,
    });

    response.json({ authUrl });
  } catch (error) {
    console.error("[Comments] Auth start error:", error.message);
    response.status(500).json({ error: "Authentication failed to start" });
  }
}

/**
 * IndieAuth callback
 * GET /comments/auth/callback?code={code}&state={state}
 */
async function authCallback(request, response) {
  const { application } = request.app.locals;
  let returnUrl;

  try {
    const { code, state, error: authError } = request.query;

    // Look up session
    const sessionsCollection = application.collections.get("comment_sessions");
    const session =
      typeof state === "string"
        ? await findSession(application, { state })
        : null;
    returnUrl = session?.return_url;

    if (authError) {
      return response.redirect(errorPath(returnUrl, authError));
    }

    if (typeof code !== "string" || typeof state !== "string") {
      return response.redirect(errorPath(returnUrl, "missing_params"));
    }

    // Only the browser that started this flow may finish it, and only once:
    // a replayed callback would re-run the exchange, which an attacker-run
    // authorization server accepts every time
    const binding = request.cookies?.[BINDING_COOKIE];
    if (
      !session ||
      typeof binding !== "string" ||
      session.binding_hash !== hashToken(binding) ||
      session.consumed ||
      session.authenticated
    ) {
      return response.redirect(errorPath(returnUrl, "invalid_state"));
    }

    // Claim the row atomically so two concurrent callbacks cannot both pass
    const claim = await sessionsCollection.updateOne(
      { state, consumed: { $ne: true } },
      { $set: { consumed: true } },
    );
    if (claim.modifiedCount !== 1) {
      return response.redirect(errorPath(returnUrl, "invalid_state"));
    }
    response.clearCookie(BINDING_COOKIE);

    // When the server published metadata it also returns `iss`, which must
    // equal the issuer from that document by simple string comparison. Servers
    // predating metadata record no issuer, so the check does not apply to them.
    if (!issuerMatches(request.query.iss, session.issuer)) {
      console.warn(
        `[Comments] Issuer mismatch: got ${request.query.iss}, expected ${session.issuer}`,
      );
      await sessionsCollection.deleteOne({ state });
      return response.redirect(errorPath(returnUrl, "invalid_issuer"));
    }

    // Exchange code for profile
    const result = await exchangeCode({
      authorizationEndpoint: session.authorization_endpoint,
      code,
      clientId: session.client_id,
      redirectUri: session.redirect_uri,
      codeVerifier: session.code_verifier,
    });

    // IndieAuth 5.4: the authorization server may only speak for the profile
    // URL the visitor entered. When it returns a different one, re-discover
    // that URL and require it to declare the same authorization endpoint,
    // otherwise any endpoint could claim any identity — the owner's included.
    const legitimate = await verifyProfileUrl(
      result.me,
      session.me,
      session.authorization_endpoint,
    );
    if (!legitimate) {
      console.warn(
        `[Comments] Rejected profile URL ${result.me} claimed by ${session.authorization_endpoint}`,
      );
      await sessionsCollection.deleteOne({ state });
      return response.redirect(errorPath(returnUrl, "profile_mismatch"));
    }

    // Fetch profile info
    const profile = await fetchProfile(result.me);

    // The session id is new: `state` has been in URLs and server logs
    const sessionId = generateState();

    // Update session with authenticated user info
    await sessionsCollection.updateOne(
      { state },
      {
        $set: {
          authenticated: true,
          session_id: sessionId,
          user: {
            url: result.me,
            name: (profile.name || new URL(result.me).hostname).slice(0, 100),
            // Stored with every comment, so not an image inside the address
            photo:
              /^https?:\/\//i.test(profile.photo) && profile.photo.length <= 2000
                ? profile.photo
                : "",
          },
        },
      },
    );

    // Set session cookie
    response.cookie("comment_session", sessionId, {
      httpOnly: true,
      secure: request.secure,
      sameSite: "strict",
      maxAge: SESSION_MAX_AGE,
    });

    // Redirect back to the post. Checked again because rows written before
    // the check existed may still hold an absolute URL.
    response.redirect(safeReturnPath(session.return_url));
  } catch (error) {
    console.error("[Comments] Auth callback error:", error.message);
    response.redirect(errorPath(returnUrl, "exchange_failed"));
  }
}

/**
 * Submit a comment
 * POST /comments/api/submit
 * Body: { content: "...", target: "https://..." }
 * Requires comment_session cookie
 */
async function submit(request, response) {
  const { application } = request.app.locals;

  try {
    const config = application.comments || {};

    // Two auth paths: (1) comment_session cookie (IndieAuth visitor)
    //                  (2) Indiekit admin session (site owner)
    let commentUser = await getVisitor(request);

    // Fall back to admin session (site owner commenting on own posts)
    if (!commentUser && request.session?.access_token) {
      commentUser = getOwner(request);
    }

    if (!commentUser) {
      return response.status(401).json({ error: "Please sign in to comment" });
    }

    const isBlocked = await getIsBlocked(application, getSiteUrl(request));
    if (isBlocked({ author: commentUser, published: new Date().toISOString() })) {
      return response
        .status(403)
        .json({ error: "You can’t comment on this website" });
    }

    const { content } = request.body;
    const target = getPageUrl(request, request.body.target);

    if (!target) {
      return response
        .status(400)
        .json({ error: "Target must be a page on this website" });
    }

    // Sanitize content
    const sanitized = sanitizeComment(content, config.maxLength || 2000);
    if (!sanitized.valid) {
      return response.status(400).json({ error: sanitized.error });
    }

    // Check rate limit
    // request.ip honours trust proxy; the raw X-Forwarded-For header does not
    // and is whatever the client sends, so it is not an identity
    const ipHash = hashIP(request.ip || "unknown");
    const limits = config.rateLimit || { perHour: 5, perDay: 20 };
    const rateCheck = await checkRateLimit(
      application,
      { authorUrl: commentUser.url, ipHash },
      limits,
    );
    if (!rateCheck.allowed) {
      return response.status(429).json({ error: rateCheck.reason });
    }

    // Insert comment
    const comment = await insertComment(application, {
      target,
      author: commentUser,
      content: {
        text: sanitized.text,
        html: sanitized.html,
      },
      ip_hash: ipHash,
    });

    response.status(201).json({
      success: true,
      comment: commentToJf2(comment),
    });
  } catch (error) {
    console.error("[Comments] Submit error:", error.message);
    response.status(500).json({ error: "Failed to post comment" });
  }
}

/**
 * Check current session
 * GET /comments/api/session
 * Returns user info if authenticated, { user: null } otherwise
 */
async function session(request, response) {
  try {
    response.json({ user: await getVisitor(request) });
  } catch {
    response.json({ user: null });
  }
}

/**
 * Sign out
 * POST /comments/api/sign-out
 *
 * Scripts can’t delete the cookie themselves, as it’s hidden from them
 */
async function signOut(request, response) {
  const { application } = request.app.locals;
  const sessionId = request.cookies?.comment_session;

  try {
    if (typeof sessionId === "string") {
      await application.collections
        .get("comment_sessions")
        .deleteOne({ session_id: sessionId });
    }
    response.clearCookie("comment_session");
    response.json({ success: true });
  } catch (error) {
    console.error("[Comments] Sign out error:", error.message);
    response.status(500).json({ error: "Failed to sign out" });
  }
}

/**
 * Check if current visitor is the site owner (admin session)
 * GET /comments/api/is-owner
 * Uses Indiekit's admin session — not the comments IndieAuth session
 */
async function isOwner(request, response) {
  const { application, publication } = request.app.locals;

  try {
    // Check Indiekit admin session (set by @indiekit/endpoint-auth)
    const session = request.session;
    if (!session?.access_token) {
      return response.status(401).json({ isOwner: false });
    }

    // Build syndication targets map keyed by service.name
    const syndicationTargets = {};
    if (publication?.syndicationTargets) {
      for (const target of publication.syndicationTargets) {
        const info = target.info;
        if (info?.uid && info?.service?.name) {
          syndicationTargets[info.service.name] = info.uid;
        }
      }
    }

    // Reply targets: maps detected platform to syndicator service.name.
    // Configurable via plugin options (replyTargets). Default maps each
    // platform to its matching syndicator name for external-account setups.
    const commentOptions = application.comments || {};
    const replyTargets = commentOptions.replyTargets || {
      mastodon: "Mastodon",
      activitypub: "ActivityPub (Fediverse)",
      bluesky: "Bluesky",
    };

    response.json({
      isOwner: true,
      ...getOwner(request),
      syndicationTargets,
      replyTargets,
    });
  } catch {
    response.status(401).json({ isOwner: false });
  }
}

/**
 * Submit an owner reply to a native comment
 * POST /comments/api/reply
 * Body: { parent_id, content, target }
 * Requires admin session (not IndieAuth)
 */
async function submitReply(request, response) {
  const { application } = request.app.locals;

  try {
    // Verify admin session
    const session = request.session;
    if (!session?.access_token) {
      return response.status(401).json({ error: "Admin session required" });
    }

    const { parent_id, content } = request.body;
    const target = getPageUrl(request, request.body.target);

    if (!parent_id || !content || !target) {
      return response
        .status(400)
        .json({ error: "Missing parent_id, content, or target" });
    }

    const parent = await getComment(application, parent_id);
    if (!parent) {
      return response.status(404).json({ error: "Comment not found" });
    }

    // Sanitize content
    const sanitized = sanitizeComment(
      content,
      application.comments?.maxLength || 2000,
    );
    if (!sanitized.valid) {
      return response.status(400).json({ error: sanitized.error });
    }

    const comment = await insertComment(application, {
      target,
      parent_id: parent._id,
      author: getOwner(request),
      content: {
        text: sanitized.text,
        html: sanitized.html,
      },
      is_owner: true,
    });

    response.status(201).json({
      success: true,
      comment: commentToJf2(comment),
    });
  } catch (error) {
    console.error("[Comments] Reply error:", error.message);
    response.status(500).json({ error: "Failed to post reply" });
  }
}

/**
 * Hide a comment (soft delete)
 * POST /comments/hide
 * Body: { id: "..." }
 */
async function hide(request, response) {
  const { application } = request.app.locals;

  try {
    const { id, action } = request.body;
    if (!id) {
      return response.status(400).redirect(request.get("referer") || "/comments");
    }

    if (action === "restore") {
      await restoreComment(application, id);
    } else {
      await hideComment(application, id);
    }

    response.redirect(request.get("referer") || "/comments");
  } catch (error) {
    console.error("[Comments] Hide error:", error.message);
    response.redirect(request.get("referer") || "/comments");
  }
}

/**
 * Purge a comment (permanent delete)
 * POST /comments/purge
 * Body: { id: "..." }
 */
async function purge(request, response) {
  const { application } = request.app.locals;

  try {
    const { id } = request.body;
    if (!id) {
      return response.status(400).redirect(request.get("referer") || "/comments");
    }

    await purgeComment(application, id);
    response.redirect(request.get("referer") || "/comments");
  } catch (error) {
    console.error("[Comments] Purge error:", error.message);
    response.redirect(request.get("referer") || "/comments");
  }
}

export const commentsController = {
  dashboard,
  apiComments,
  startAuth,
  authCallback,
  submit,
  requireJson,
  session,
  signOut,
  isOwner,
  submitReply,
  hide,
  purge,
};
