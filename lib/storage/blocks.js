/**
 * People and domains that were blocked
 *
 * In `@rmdes/indiekit-endpoint-webmention-io` or
 * `@rmdes/indiekit-endpoint-conversations`, which share their lists. Without
 * either, nobody is. Read each time, so undoing a block brings comments back.
 * @module storage/blocks
 */

const normalize = (url) =>
  String(url ?? "")
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\/(www\.)?/, "")
    .replace(/\/+$/, "")
    // The other address of a Mastodon profile
    .replace(/^([^/]+)\/users\/([^/]+)$/, "$1/@$2");

const hostname = (url) => normalize(url).split(/[/:?#]/)[0];

const all = async (application, name) =>
  (await application.collections.get(name)?.find({}).toArray()) ?? [];

/**
 * Get a test for whether a comment is by someone who is blocked
 * @param {object} application - Indiekit application
 * @param {string} siteUrl - Address of the site: its owner is never blocked
 * @returns {Promise<(comment: {author: object, published: string}) => boolean>} Test
 */
export async function getIsBlocked(application, siteUrl) {
  const [domains, authors] = await Promise.all([
    all(application, "webmentionBlocklist"),
    all(application, "webmentionBlockedAuthors"),
  ]);
  const blockedDomains = new Map(
    domains.map((entry) => [hostname(entry.domain), entry]),
  );
  const blockedAuthors = new Set(authors.map(({ url }) => normalize(url)));
  const owner = normalize(siteUrl);

  return ({ author, published }) => {
    const url = normalize(author?.url);
    if (!url || url === owner) return false;
    if (blockedAuthors.has(url)) return true;

    const entry = blockedDomains.get(hostname(url));
    if (!entry) return false;
    // What a domain sent before it was put in quarantine stays
    return entry.status !== "quarantined" || published > entry.blockedAt;
  };
}
