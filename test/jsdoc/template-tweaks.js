import { expect } from 'chai';
import { createRequire } from 'module';
import fs from 'fs';

import { addSourceLinks } from '../../jsdoc-custom-plugins/template-tweaks/external-source-links.cjs';

const require = createRequire(import.meta.url);

describe('JSDoc custom plugins: template-tweaks', function() {
  describe('external-source-links', function() {
    it('adds the "Source:" entry to the default details template, before the "Tutorials:" entry', function() {
      const detailsTemplate = fs.readFileSync(require.resolve('jsdoc/templates/default/tmpl/details.tmpl'), 'utf8');
      const output = addSourceLinks(detailsTemplate);
      const sourceLinksIndex = output.indexOf('self.externalsourcelink(meta.shortpath)');
      expect(sourceLinksIndex).to.be.greaterThan(-1);
      expect(sourceLinksIndex).to.be.lessThan(output.indexOf('<dt class="tag-tutorial">Tutorials:</dt>'));
    });

    it('throws if the insertion point is not found', function() {
      expect(() => addSourceLinks('<dl class="details"></dl>')).to.throw(/could not find insertion point/);
    });
  });
});
