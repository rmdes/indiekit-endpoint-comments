# @rmdes/indiekit-endpoint-comments

Comments for [Indiekit](https://getindiekit.com). Visitors sign in with their own website, using [IndieAuth](https://indieauth.net), and comment on your posts. You can reply to comments, and hide or delete them.

Works with any theme, and with any database Indiekit supports.

## Installation

```sh
npm install @rmdes/indiekit-endpoint-comments
```

```js
// indiekit.config.js
export default {
  plugins: ["@rmdes/indiekit-endpoint-comments"],
  "@rmdes/indiekit-endpoint-comments": {
    owner: {
      name: "Ada Lovelace",
      photo: "https://website.example/ada.jpg",
    },
  },
};
```

A database is needed. `/comments` has to be served from the same address as your website, as signing in uses cookies. If a web server sends only some addresses to Indiekit, add `/comments` to them.

## Options

| Option         | Type     | Description                                                                                                                       |
| :------------- | :------- | :-------------------------------------------------------------------------------------------------------------------------------- |
| `mountPath`    | `string` | Path to the comments. _Optional_, defaults to `/comments`.                                                                        |
| `owner`        | `object` | Your `name` and `photo`, shown next to your comments. _Optional_, defaults to the environment variables `AUTHOR_NAME` and `AUTHOR_AVATAR`, then to your website’s domain. |
| `maxLength`    | `number` | Most characters in a comment. _Optional_, defaults to `2000`.                                                                     |
| `rateLimit`    | `object` | Most comments a visitor can add. _Optional_, defaults to `{ perHour: 5, perDay: 20 }`.                                            |
| `replyTargets` | `object` | Which syndicator a theme should use to answer a reply from `mastodon`, `activitypub` or `bluesky`. _Optional_, defaults to the syndicator for each. |

## Show comments in your theme

Add this to the page for a post, whichever site generator you use:

```html
<div data-comments></div>
<script src="/comments/comments.js" defer></script>
```

This shows the comments, a form to sign in, and a form to comment. When you are signed in to Indiekit, it also lets you reply.

Comments belong to the page’s canonical address (`<link rel="canonical">`), or to its own address if it has none. Give another address with `data-comments="https://website.example/notes/1/"`.

It comes without styles. Every element has a class to style:

| Class                                       | Element                              |
| :------------------------------------------ | :----------------------------------- |
| `comments__status`                          | Messages, such as errors             |
| `comments__account`                         | Around the forms                     |
| `comments__sign-in`, `comments__form`, `comments__reply` | Forms                   |
| `comments__field`, `comments__input`, `comments__button` | Parts of a form         |
| `comments__user`                            | Who is signed in                     |
| `comments__list`, `comments__replies`       | Lists of comments                    |
| `comments__item`, `comments__item--owner`   | A comment, and one by you            |
| `comments__photo`, `comments__author`, `comments__date`, `comments__content` | Parts of a comment |

Its text is in English. For anything else, use the API.

## API

| Method | Path                                          | Description                                               |
| :----- | :-------------------------------------------- | :-------------------------------------------------------- |
| `GET`  | `/comments/api/comments?target=&limit=&page=` | Comments on a page, or on every page, as a JF2 feed       |
| `GET`  | `/comments/api/session`                       | The visitor signed in, as `{ user }`                      |
| `POST` | `/comments/api/auth`                          | Start to sign in, with `{ me, returnUrl }`. Answers with `{ authUrl }`, to send the visitor to |
| `POST` | `/comments/api/sign-out`                      | Sign out, with `{}`                                       |
| `POST` | `/comments/api/submit`                        | Add a comment, with `{ target, content }`                 |
| `POST` | `/comments/api/reply`                         | Reply to a comment as the owner, with `{ parent_id, target, content }` |
| `GET`  | `/comments/api/is-owner`                      | Your name, photo and syndicators, if signed in to Indiekit |

Requests that change something have to be sent as JSON. `returnUrl` has to be a path on your website, and `target` one of its pages.

If signing in doesn’t work, the visitor returns to `returnUrl` with a reason in `auth_error`, such as `access_denied`.

Comments are plain text, in which `**bold**`, `*italic*` and `[links](https://website.example)` are recognised. `content.html` is safe to show as HTML.

## How it works

- Comments are shown straight away. Hide or delete them at `/comments` in Indiekit.
- People and domains blocked in [@rmdes/indiekit-endpoint-webmention-io](https://github.com/rmdes/indiekit-endpoint-webmention-io) or [@rmdes/indiekit-endpoint-conversations](https://github.com/rmdes/indiekit-endpoint-conversations) can’t comment. What they wrote before is hidden, with the answers to it, until you unblock them.
- Visitors stay signed in for 2 hours.
- A visitor whose website doesn’t support IndieAuth is sent to [indieauth.com](https://indieauth.com).
- Limits count comments from the same website and the same IP address, of which only a hash is stored.

This plug-in only handles comments left on your website. Replies from other websites and social networks arrive as webmentions, or with [@rmdes/indiekit-endpoint-conversations](https://github.com/rmdes/indiekit-endpoint-conversations).

## Changes in 1.5.0

- Signing out works. Before, visitors stayed signed in.
- Sign-ins end after 2 hours on the server too. Visitors signed in during the update need to sign in again.
- Comments are only accepted for pages on your own website, and only as JSON. A theme that sends forms needs to send JSON.
- A theme with its own sign-out button needs to use `/comments/api/sign-out`.
- Works with databases other than MongoDB. Existing comments are kept as they are.
- Removed the `relMeAuthFallback` option, which did nothing.

## License

MIT
