/**
 * Comments for any theme
 *
 *   <div data-comments></div>
 *   <script src="/comments/comments.js" defer></script>
 *
 * Shows a page’s comments, and lets visitors sign in and add their own. Comes
 * without styles: every element has a class to style. The page is the one in
 * `data-comments`, or else the page’s canonical address.
 */
(() => {
  const root = document.querySelector("[data-comments]");
  if (!root) return;

  const api = new URL("api/", document.currentScript.src).href;
  const canonical = document.querySelector("link[rel=canonical]");
  const target = new URL(
    root.dataset.comments || canonical?.href || location.pathname,
    location.href,
  ).href;

  const errors = {
    access_denied: "You didn’t allow this website to sign you in.",
    invalid_state: "That sign-in has ended. Please try again.",
    profile_mismatch: "Your website didn’t confirm who you are.",
  };

  /** Make an element; text is never read as HTML */
  const make = (tag, className, properties = {}, ...children) => {
    const element = document.createElement(tag);
    element.className = `comments__${className}`;
    Object.assign(element, properties);
    element.append(...children);
    return element;
  };

  const send = async (path, body) => {
    const response = await fetch(api + path, {
      ...(body && {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      }),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || "Something went wrong.");
    return data;
  };

  const status = make("p", "status", { role: "status" });
  const account = make("div", "account");
  const list = make("ol", "list");
  root.classList.add("comments");
  root.append(status, account, list);

  /** Make a form that says what went wrong, and can’t be sent twice */
  const makeForm = (name, field, label, submit) => {
    const button = make("button", "button", { type: "submit" }, label);
    const form = make("form", name, {}, field, button);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      button.disabled = true;
      status.textContent = "";
      try {
        await submit(field.querySelector("input, textarea"));
      } catch (error) {
        status.textContent = error.message;
      }
      button.disabled = false;
    });
    return form;
  };

  const makeField = (label, tag, properties) =>
    make("label", "field", {}, label, make(tag, "input", properties));

  const textField = (label) =>
    makeField(label, "textarea", { required: true, rows: 4 });

  const showComment = (comment, replies, isOwner) => {
    const { author } = comment;
    const item = make("li", comment.is_owner ? "item comments__item--owner" : "item");
    if (author.photo) {
      item.append(
        make("img", "photo", { src: author.photo, alt: "", loading: "lazy", width: 32, height: 32 }),
      );
    }
    item.append(
      make("a", "author", { href: author.url, rel: "nofollow ugc" }, author.name || author.url),
      " ",
      make(
        "time",
        "date",
        { dateTime: comment.published },
        new Date(comment.published).toLocaleDateString(
          document.documentElement.lang || undefined,
          { dateStyle: "medium" },
        ),
      ),
      // Made by the plug-in from plain text, so safe to show as HTML
      make("div", "content", { innerHTML: comment.content.html }),
    );
    if (isOwner && !comment.parent_id) {
      const reply = make("button", "button", { type: "button" }, "Reply");
      reply.addEventListener("click", () => {
        reply.replaceWith(
          makeForm("reply", textField("Your reply"), "Reply", async (input) => {
            await send("reply", { parent_id: comment._id, target, content: input.value });
            await showComments(isOwner);
          }),
        );
      });
      item.append(reply);
    }
    if (replies.length > 0) {
      item.append(
        make("ol", "replies", {}, ...replies.map((each) => showComment(each, [], isOwner))),
      );
    }
    return item;
  };

  const showComments = async (isOwner) => {
    const { children } = await send(
      `comments?limit=100&target=${encodeURIComponent(target)}`,
    );
    const ids = new Set(children.map((comment) => comment._id));
    list.replaceChildren(
      ...children
        .filter((comment) => !ids.has(comment.parent_id))
        .map((comment) =>
          showComment(
            comment,
            children.filter((each) => each.parent_id === comment._id).reverse(),
            isOwner,
          ),
        ),
    );
  };

  const showAccount = (user, isOwner) => {
    if (!user) {
      const field = makeField("Your website", "input", {
        type: "text",
        inputMode: "url",
        autocomplete: "url",
        placeholder: "example.com",
        required: true,
      });
      account.replaceChildren(
        makeForm("sign-in", field, "Sign in to comment", async (input) => {
          const { authUrl } = await send("auth", {
            me: input.value.trim(),
            returnUrl: `${location.pathname}#${root.id}`,
          });
          location.assign(authUrl);
        }),
      );
      return;
    }

    const signedIn = make("p", "user", {}, `Signed in as ${user.name} `);
    if (!isOwner) {
      const signOut = make("button", "button", { type: "button" }, "Sign out");
      signOut.addEventListener("click", async () => {
        try {
          await send("sign-out", {});
          showAccount();
        } catch (error) {
          status.textContent = error.message;
        }
      });
      signedIn.append(signOut);
    }
    account.replaceChildren(
      signedIn,
      makeForm("form", textField("Your comment"), "Comment", async (input) => {
        await send("submit", { target, content: input.value });
        input.value = "";
        await showComments(isOwner);
        status.textContent = "Your comment has been added.";
      }),
    );
  };

  const start = async () => {
    const url = new URL(location.href);
    const code = url.searchParams.get("auth_error");
    if (code) {
      status.textContent =
        errors[code] || "Sign-in didn’t work. Please try again.";
      url.searchParams.delete("auth_error");
      history.replaceState(null, "", url);
    }

    const [{ user }, owner] = await Promise.all([
      send("session"),
      send("is-owner").catch(() => ({})),
    ]);
    showAccount(user || (owner.isOwner && owner), owner.isOwner && !user);
    await showComments(owner.isOwner);
  };

  root.id ||= "comments";
  start().catch((error) => {
    status.textContent = error.message;
  });
})();
