import path from "node:path";
import express from "express";
import cookieParser from "cookie-parser";

import { commentsController } from "./lib/controllers/comments.js";
import { COMMENTS_BLOCKS } from "./lib/blocks.js";

const defaults = {
  mountPath: "/comments",
  rateLimit: {
    perHour: 5,
    perDay: 20,
  },
  maxLength: 2000,
};

const assetsDirectory = path.join(import.meta.dirname, "assets");

const router = express.Router();

export default class CommentsEndpoint {
  name = "Comments endpoint";

  constructor(options = {}) {
    this.options = { ...defaults, ...options };
    this.mountPath = this.options.mountPath;
  }

  get localesDirectory() {
    return path.join(import.meta.dirname, "locales");
  }

  get navigationItems() {
    return {
      href: this.options.mountPath,
      text: "comments.title",
      requiresDatabase: true,
    };
  }

  get blocks() {
    return COMMENTS_BLOCKS;
  }

  get routes() {
    router.get("/", commentsController.dashboard);
    router.post("/hide", commentsController.hide);
    router.post("/purge", commentsController.purge);
    return router;
  }

  get routesPublic() {
    const publicRouter = express.Router();
    const { requireJson } = commentsController;
    publicRouter.use(cookieParser());
    publicRouter.get("/comments.js", (request, response) =>
      response.sendFile("comments.js", { root: assetsDirectory, maxAge: "1h" }),
    );
    publicRouter.get("/api/comments", commentsController.apiComments);
    publicRouter.get("/api/session", commentsController.session);
    publicRouter.get("/api/is-owner", commentsController.isOwner);
    publicRouter.post("/api/submit", requireJson, commentsController.submit);
    publicRouter.post("/api/reply", requireJson, commentsController.submitReply);
    publicRouter.post("/api/auth", requireJson, commentsController.startAuth);
    publicRouter.post("/api/sign-out", requireJson, commentsController.signOut);
    publicRouter.get("/auth/callback", commentsController.authCallback);
    return publicRouter;
  }

  init(Indiekit) {
    Indiekit.addCollection("comments", [{ key: { target: 1 } }]);
    Indiekit.addCollection("comment_sessions");
    Indiekit.addEndpoint(this);

    if (!Indiekit.config.application.comments) {
      Indiekit.config.application.comments = this.options;
    }
  }
}
