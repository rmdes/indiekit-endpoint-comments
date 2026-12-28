/**
 * Sign-ins: one document per sign-in, which becomes the visitor’s session
 * once their website has confirmed who they are
 * @module storage/sessions
 */

/** Sign-ins, finished or not, end after 2 hours */
export const SESSION_MAX_AGE = 2 * 60 * 60 * 1000;

const HOUR = 60 * 60 * 1000;

/** Sign-ins one address can start in an hour, as each one fetches a website */
const SIGN_INS_PER_HOUR = 20;

const getCollection = (application) =>
  application.collections.get("comment_sessions");

const fromNow = (ms) => new Date(Date.now() + ms).toISOString();

/**
 * Store a new sign-in, and delete those that have ended
 *
 * Not every database can expire documents itself, so each document says when
 * it ends. Those stored before 1.5.0 don’t, and are deleted too.
 * @param {object} application - Indiekit application
 * @param {object} session - Sign-in
 */
export async function createSession(application, session) {
  const collection = getCollection(application);
  await collection.deleteMany({
    $or: [
      { expires_at: { $lte: fromNow(0) } },
      { expires_at: { $exists: false } },
    ],
  });
  await collection.insertOne({
    ...session,
    expires_at: fromNow(SESSION_MAX_AGE),
  });
}

/**
 * Get a sign-in that hasn’t ended
 * @param {object} application - Indiekit application
 * @param {object} filter - Filter
 * @returns {Promise<object|null>} Sign-in
 */
export function findSession(application, filter) {
  return getCollection(application).findOne({
    ...filter,
    expires_at: { $gt: fromNow(0) },
  });
}

/**
 * Check if an address may start another sign-in
 * @param {object} application - Indiekit application
 * @param {string} ipHash - Hash of the client IP (`hashIP`)
 * @returns {Promise<boolean>} True if it may
 */
export async function checkSignInLimit(application, ipHash) {
  const started = await getCollection(application).countDocuments({
    ip_hash: ipHash,
    expires_at: { $gt: fromNow(SESSION_MAX_AGE - HOUR) },
  });
  return started < SIGN_INS_PER_HOUR;
}
