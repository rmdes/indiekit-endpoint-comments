/**
 * Comment items storage
 * @module storage/comment-items
 */

import { newId, toId } from "./id.js";

/**
 * Get the comments collection
 * @param {object} application - Indiekit application
 * @returns {object} Collection
 */
function getCollection(application) {
  return application.collections.get("comments");
}

/**
 * Find comments, newest first
 * @param {object} application - Indiekit application
 * @param {object} filter - Filter
 * @param {object} [options] - `limit` and `page`
 * @returns {Promise<Array>} Array of comments
 */
async function findPage(application, filter, { limit = 50, page = 1 } = {}) {
  // ponytail: reads the earlier pages too, as not every database can skip
  const comments = await getCollection(application)
    .find(filter)
    .sort({ published: -1 })
    .limit(limit * page)
    .toArray();
  return comments.slice(limit * (page - 1));
}

/**
 * Match a page’s address with and without a trailing slash
 * @param {string} targetUrl - Page address
 * @returns {object} Filter
 */
function matchTarget(targetUrl) {
  const url = URL.canParse(targetUrl) ? new URL(targetUrl).href : targetUrl;
  const normalized = url.replace(/#.*$/, "").replace(/\/$/, "");
  return { $in: [normalized, `${normalized}/`] };
}

/**
 * Get a comment
 * @param {object} application - Indiekit application
 * @param {string} commentId - Comment ID
 * @returns {Promise<object|null>} Comment
 */
export async function getComment(application, commentId) {
  return getCollection(application).findOne({ _id: toId(commentId) });
}

/**
 * Insert a new comment
 * @param {object} application - Indiekit application
 * @param {object} comment - Comment data
 * @returns {Promise<object>} Inserted comment
 */
export async function insertComment(application, comment) {
  const collection = getCollection(application);
  const host = authorHost(comment.author?.url);
  const doc = {
    _id: newId(),
    ...comment,
    // Counted by checkRateLimit
    ...(host && { author_host: host }),
    published: new Date().toISOString(),
    status: "public",
  };
  await collection.insertOne(doc);
  return doc;
}

/**
 * Get comments for a target URL, without those by someone who is blocked, and
 * the answers to them
 * @param {object} application - Indiekit application
 * @param {string} [targetUrl] - Filter by target URL (omit for all)
 * @param {object} [options] - Query options, and `isBlocked`
 * @returns {Promise<Array>} Array of comments
 */
export async function getComments(application, targetUrl, options = {}) {
  const { limit = 50, page = 1, isBlocked = () => false } = options;
  // ponytail: reads every comment, as a page has to be full after leaving some out
  const comments = await getCollection(application)
    .find({
      status: options.status || "public",
      ...(targetUrl && { target: matchTarget(targetUrl) }),
    })
    .sort({ published: -1 })
    .toArray();
  const blocked = new Set(
    comments.filter((comment) => isBlocked(comment)).map(({ _id }) => String(_id)),
  );
  return comments
    .filter(({ _id, parent_id }) => !blocked.has(String(_id)) && !blocked.has(String(parent_id)))
    .slice(limit * (page - 1), limit * page);
}

/**
 * Get all comments (admin, includes hidden)
 * @param {object} application - Indiekit application
 * @param {object} [options] - Query options
 * @returns {Promise<Array>} Array of comments
 */
export async function getAllComments(application, options = {}) {
  return findPage(
    application,
    {
      ...(options.status && { status: options.status }),
      ...(options.target && { target: matchTarget(options.target) }),
    },
    options,
  );
}

/**
 * Get comment count (optionally filtered)
 * @param {object} application - Indiekit application
 * @param {object} [filter] - Filter
 * @returns {Promise<number>} Count
 */
export async function getCommentCount(application, filter = {}) {
  const collection = getCollection(application);
  return collection.countDocuments(filter);
}

/**
 * Get unique commenter count
 * @param {object} application - Indiekit application
 * @returns {Promise<number>} Count of unique author URLs
 */
export async function getUniqueCommenterCount(application) {
  const collection = getCollection(application);
  const comments = await collection.find({ status: "public" }).toArray();
  return new Set(comments.map((comment) => comment.author?.url)).size;
}

/**
 * Hide a comment (soft delete)
 * @param {object} application - Indiekit application
 * @param {string} commentId - Comment ID
 * @returns {Promise<object>} Updated document
 */
export async function hideComment(application, commentId) {
  const collection = getCollection(application);
  return collection.findOneAndUpdate(
    { _id: toId(commentId) },
    { $set: { status: "deleted" } },
    { returnDocument: "after" },
  );
}

/**
 * Restore a hidden comment
 * @param {object} application - Indiekit application
 * @param {string} commentId - Comment ID
 * @returns {Promise<object>} Updated document
 */
export async function restoreComment(application, commentId) {
  const collection = getCollection(application);
  return collection.findOneAndUpdate(
    { _id: toId(commentId) },
    { $set: { status: "public" } },
    { returnDocument: "after" },
  );
}

/**
 * Purge a comment (permanent delete)
 * @param {object} application - Indiekit application
 * @param {string} commentId - Comment ID
 * @returns {Promise<object>} Delete result
 */
export async function purgeComment(application, commentId) {
  const collection = getCollection(application);
  return collection.deleteOne({ _id: toId(commentId) });
}

/**
 * Host of a profile URL, the unit the rate limit counts per domain
 * @param {string} [url] - Profile URL
 * @returns {string|undefined} Lowercase hostname
 */
function authorHost(url) {
  try {
    return new URL(url).hostname;
  } catch {
    return undefined;
  }
}

/**
 * Check rate limit for a commenter
 *
 * The profile URL alone is not an identity: it is whatever `me` the visitor's
 * own authorization server returns, so one domain can mint `/alias-1…N`, each
 * with a fresh allowance. Comments sharing the author URL, the author's host,
 * or the client's IP hash all count against the same limit.
 *
 * ponytail: the host is the full hostname, so wildcard subdomains are still
 * separate hosts (the IP hash catches those from one IP). Count by registrable
 * domain (public suffix list) if that is abused.
 * @param {object} application - Indiekit application
 * @param {object} commenter - Who is posting
 * @param {string} commenter.authorUrl - Author profile URL
 * @param {string} commenter.ipHash - Hash of the client IP (`hashIP`)
 * @param {object} limits - { perHour, perDay }
 * @returns {Promise<{allowed: boolean, reason?: string}>}
 */
export async function checkRateLimit(application, { authorUrl, ipHash }, limits) {
  const collection = getCollection(application);
  const now = new Date();

  const sameCommenter = [{ "author.url": authorUrl }, { ip_hash: ipHash }];
  const host = authorHost(authorUrl);
  if (host) sameCommenter.push({ author_host: host });

  const oneHourAgo = new Date(now - 60 * 60 * 1000).toISOString();
  const hourCount = await collection.countDocuments({
    $or: sameCommenter,
    published: { $gte: oneHourAgo },
  });

  if (hourCount >= limits.perHour) {
    return { allowed: false, reason: "Hourly limit reached" };
  }

  const oneDayAgo = new Date(now - 24 * 60 * 60 * 1000).toISOString();
  const dayCount = await collection.countDocuments({
    $or: sameCommenter,
    published: { $gte: oneDayAgo },
  });

  if (dayCount >= limits.perDay) {
    return { allowed: false, reason: "Daily limit reached" };
  }

  return { allowed: true };
}
