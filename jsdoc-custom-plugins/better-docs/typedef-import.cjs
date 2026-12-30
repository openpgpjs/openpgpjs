/**
 * JSDoc plugin to strip single-line `import()` typedefs, e.g. `/** @typedef {import('node:crypto')} NodeCrypto *\/`,
 * since JSDoc cannot parse `import()` types.
 *
 * Adapted from better-docs v2.7.3 (typedef-import.js).
 * https://github.com/SoftwareBrothers/better-docs
 *
 * Copyright 2019 SoftwareBrothers.co
 * Licensed under the MIT License: https://github.com/SoftwareBrothers/better-docs/blob/master/LICENSE
 */
exports.handlers = {
  beforeParse: function(e) {
    e.source = e.source.replace(/\/\*\*\s*?@typedef\s*?{\s*?import.*\*\//g, '');
  }
};
