const MAX_EMAIL_LENGTH = 254;
const EMAIL = /^[a-zA-Z0-9]+(?:[._-][a-zA-Z0-9]+)*@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$/;
const SLUG = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;

function isValidEmail(value) {
  return typeof value === "string" && value.length <= MAX_EMAIL_LENGTH && EMAIL.test(value);
}

function isValidSlug(value) {
  return typeof value === "string" && SLUG.test(value);
}

module.exports = { isValidEmail, isValidSlug };
