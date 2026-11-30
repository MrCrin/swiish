const validator = require('validator');

// Localhost addresses (e.g. admin@localhost) are useful in development but are
// not considered valid by validator.isEmail() because they have no TLD.
const LOCALHOST_EMAIL_RE = /^[^\s@]+@localhost(\.[^\s@]+)?$/;

/**
 * Validate an email address the same way everywhere an account email is
 * accepted, so an account can never be created with an address that the login
 * form would reject.
 */
function isValidEmail(value) {
  if (typeof value !== 'string') return false;
  return validator.isEmail(value) || LOCALHOST_EMAIL_RE.test(value);
}

module.exports = { isValidEmail };
