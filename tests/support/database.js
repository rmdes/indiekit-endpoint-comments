import { MongoClient } from "mongodb";
import { MongoMemoryServer } from "mongodb-memory-server";

/**
 * Open databases to test with: MongoDB, and any adapter for Indiekit’s
 * Collection API given in `TEST_ADAPTER` (a path to a module that exports
 * `open()`), as `@indiekit/adapter-sqlite` isn’t published yet
 * @returns {Promise<{database: object, close: Function}>} Database
 */
export const openDatabase = async () => {
  if (process.env.TEST_ADAPTER) {
    const { open } = await import(process.env.TEST_ADAPTER);
    return open();
  }

  const server = await MongoMemoryServer.create();
  const client = await MongoClient.connect(server.getUri());
  return {
    database: client.db("test"),
    async close() {
      await client.close();
      await server.stop();
    },
  };
};
