/**
 * The website comments are posted on, and its owner
 * @module site
 */

/**
 * Get the website’s address
 * @param {object} request - Request
 * @returns {string} URL
 */
export const getSiteUrl = ({ app }) =>
  new URL(app.locals.publication?.me || app.locals.application.url).href;

/**
 * Get the owner, as shown next to their comments
 * @param {object} request - Request
 * @returns {{url: string, name: string, photo: string}} Owner
 */
export function getOwner(request) {
  const { owner = {} } = request.app.locals.application.comments || {};
  const url = getSiteUrl(request);
  return {
    url,
    name: owner.name || process.env.AUTHOR_NAME || new URL(url).hostname,
    photo: owner.photo || process.env.AUTHOR_AVATAR || "",
  };
}

/**
 * Get the address of a page on this website
 *
 * Anything else is refused, as the address is shown as a link to the owner,
 * and comments on other websites’ pages would never be seen.
 * @param {object} request - Request
 * @param {unknown} target - Address given
 * @returns {string|undefined} URL, without a fragment
 */
export function getPageUrl(request, target) {
  if (typeof target !== "string" || !URL.canParse(target)) return;
  const url = new URL(target);
  if (url.origin !== new URL(getSiteUrl(request)).origin) return;
  url.hash = "";
  return url.href;
}
