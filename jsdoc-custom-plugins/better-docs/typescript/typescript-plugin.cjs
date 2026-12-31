/**
 * JSDoc plugin to document TypeScript source files: transpiles them to JS (preserving comments),
 * and generates JSDoc typedefs/interfaces from TS type declarations.
 *
 * Adapted from better-docs v2.7.3 (typescript.js).
 * https://github.com/SoftwareBrothers/better-docs
 *
 * Copyright 2019 SoftwareBrothers.co
 * Licensed under the MIT License: https://github.com/SoftwareBrothers/better-docs/blob/master/LICENSE
 */
const path = require('path');
const ts = require('typescript');

const typeConverter = require('./type-converter.cjs');

exports.handlers = {
  beforeParse: function(e) {
    if (path.extname(e.filename) === '.ts') {
      // adding const a = 1 ensures that the comments always will be copied,
      // even when there is no javascript inside (just interfaces)
      const result = ts.transpileModule('const _____a = 1; \n' + e.source, {
        compilerOptions: {
          target: 'esnext',
          esModuleInterop: true
        }
      });

      const types = typeConverter(e.source, e.filename);
      e.source = result.outputText + '\n' + types;
    }
  }
};
