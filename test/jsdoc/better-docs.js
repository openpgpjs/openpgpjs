import { expect } from 'chai';

import typedefImportPlugin from '../../jsdoc-custom-plugins/better-docs/typedef-import.cjs';
import typescriptPlugin from '../../jsdoc-custom-plugins/better-docs/typescript/index.cjs';

/**
 * Run a plugin's `beforeParse` handler on the given source, as JSDoc would
 * @param {Object} plugin
 * @param {String} filename
 * @param {String} source
 * @returns {String} processed source
 */
function beforeParse(plugin, filename, source) {
  const event = { filename, source };
  plugin.handlers.beforeParse(event);
  return event.source;
}

describe('JSDoc custom plugins: better-docs', function() {
  describe('typedef-import', function() {
    it('strips single-line `import()` typedefs', function() {
      const output = beforeParse(typedefImportPlugin, 'util.js', [
        "/** @typedef {import('node:crypto')} NodeCrypto */",
        'export const a = 1;'
      ].join('\n'));
      expect(output).to.not.include('import(');
      expect(output).to.include('export const a = 1;');
    });
  });

  describe('typescript', function() {
    const source = [
      "import type { Enums } from './enums';",
      '/**',
      ' * Some type',
      ' */',
      "export type Foo = { armor: Enums['armor'] };",
      '/**',
      ' * Some function',
      ' * @param x - input',
      ' */',
      "export function doIt(x: Enums['packet']): Enums['curve'] { return x as any; }"
    ].join('\n');

    it('transpiles TS sources and generates typedefs, with indexed-access types converted to dotted syntax', function() {
      const output = beforeParse(typescriptPlugin, 'test.ts', source);
      expect(output).to.include('export function doIt(x) {'); // type annotations removed
      expect(output).to.include('@typedef {object} Foo');
      expect(output).to.include('@property {Enums.armor} armor');
      expect(output).to.include('@return {Enums.curve}');
      expect(output).to.not.include("Enums['");
    });

    it('leaves non-TS sources untouched', function() {
      expect(beforeParse(typescriptPlugin, 'test.js', source)).to.equal(source);
    });
  });
});
