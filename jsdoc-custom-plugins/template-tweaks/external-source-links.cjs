/**
 * JSDoc plugin to link each documented symbol to its externally hosted source (instead of generating source pages),
 * by adding a "Source:" entry to the default template's details section.
 *
 * Configuration: `templates.default.externalSourceLinks.urlPrefix`, which may contain the placeholders
 * `{packageRepositoryUrl}` and `{packageVersion}`, replaced with `repository.url` and `version`
 * from the package.json in the working directory.
 * Set `"outputSourceFiles": false` to avoid also generating the default source pages.
 */
const fs = require('fs');
const path = require('path');
const underscore = require('underscore');

const SOURCE_LINKS_TMPL = `    <?js if (data.meta && self.externalSourceLinks) {?>
    <dt class="tag-source">Source:</dt>
    <dd class="tag-source"><ul class="dummy"><li>
        <?js= self.externalsourcelink(meta.shortpath) ?>, <?js= self.externalsourcelink(meta.shortpath, 'line ' + meta.lineno, meta.lineno) ?>
    </li></ul></dd>
    <?js } ?>

`;
// the source links are inserted right before the "Tutorials:" entry (i.e. right after the default "Source:" one)
const INSERT_BEFORE = '    <?js if (data.tutorials && tutorials.length) {?>';

/**
 * @param {String} detailsTemplate - source of the default template's `details.tmpl`
 * @returns {String} template source with the external "Source:" entry added
 */
function addSourceLinks(detailsTemplate) {
  if (!detailsTemplate.includes(INSERT_BEFORE)) {
    throw new Error('external-source-links plugin: could not find insertion point in details template');
  }
  return detailsTemplate.replace(INSERT_BEFORE, SOURCE_LINKS_TMPL + INSERT_BEFORE);
}

exports.addSourceLinks = addSourceLinks;

exports.handlers = {
  parseBegin() {
    // JSDoc modules can only be loaded while JSDoc is running (not e.g. when importing `addSourceLinks` in tests)
    const env = require('jsdoc/env');
    const helper = require('jsdoc/util/templateHelper');
    const { Template } = require('jsdoc/template');

    const config = env.conf.templates && env.conf.templates.default && env.conf.templates.default.externalSourceLinks;
    const { repository, version } = JSON.parse(fs.readFileSync(path.resolve('package.json'), 'utf8'));
    const urlPrefix = config && config.urlPrefix
      .replace('{packageRepositoryUrl}', repository.url)
      .replace('{packageVersion}', version);

    // helpers available to templates as `self.*`
    Template.prototype.externalSourceLinks = config;
    Template.prototype.externalsourcelink = (filePath, linkText, lineno) => helper.linkto(
      urlPrefix + filePath, linkText || filePath, null, lineno ? `L${lineno}` : null
    );

    const originalLoad = Template.prototype.load;
    Template.prototype.load = function(file) {
      if (path.basename(file) !== 'details.tmpl') {
        return originalLoad.call(this, file);
      }
      return underscore.template(addSourceLinks(fs.readFileSync(file, 'utf8')), null, this.settings);
    };
  }
};
