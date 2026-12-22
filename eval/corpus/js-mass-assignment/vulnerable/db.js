const users = new Map([
  ["u1", { id: "u1", name: "Ann", email: "ann@example.com", role: "member" }],
]);

module.exports = {
  users: {
    findById: async (id) => users.get(id),
    save: async (user) => users.set(user.id, user),
  },
};
