// In-memory stand-in for the few MongoDB collection methods the controller and
// storage use. Supports equality on dotted paths, comparisons, $exists and $or — enough to
// run the real queries, and a query using anything else fails loudly.

const get = (doc, path) => path.split(".").reduce((value, key) => value?.[key], doc);

function matches(doc, filter) {
  return Object.entries(filter).every(([key, condition]) => {
    if (key === "$or") return condition.some((sub) => matches(doc, sub));
    const value = get(doc, key);
    if (condition && typeof condition === "object" && !Array.isArray(condition)) {
      return Object.entries(condition).every(([op, operand]) => {
        if (op === "$ne") return value !== operand;
        if (op === "$gte") return value >= operand;
        if (op === "$gt") return value > operand;
        if (op === "$lte") return value <= operand;
        if (op === "$exists") return (value !== undefined) === operand;
        throw new Error(`fake collection: unsupported operator ${op}`);
      });
    }
    return value === condition;
  });
}

export function fakeCollection(docs = []) {
  return {
    docs,
    async findOne(filter) {
      return docs.find((doc) => matches(doc, filter)) || null;
    },
    async countDocuments(filter) {
      return docs.filter((doc) => matches(doc, filter)).length;
    },
    async insertOne(doc) {
      docs.push(doc);
      return { insertedId: String(docs.length) };
    },
    async updateOne(filter, { $set }) {
      const doc = docs.find((d) => matches(d, filter));
      if (!doc) return { matchedCount: 0, modifiedCount: 0 };
      Object.assign(doc, $set);
      return { matchedCount: 1, modifiedCount: 1 };
    },
    async findOneAndUpdate(filter, update) {
      const doc = docs.find((d) => matches(d, filter)) || null;
      if (doc) Object.assign(doc, update.$set);
      return doc;
    },
    async deleteMany(filter) {
      const kept = docs.filter((doc) => !matches(doc, filter));
      docs.splice(0, docs.length, ...kept);
    },
    async deleteOne(filter) {
      const index = docs.findIndex((doc) => matches(doc, filter));
      if (index !== -1) docs.splice(index, 1);
      return { deletedCount: index === -1 ? 0 : 1 };
    },
  };
}
