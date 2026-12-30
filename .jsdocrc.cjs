const pkg = require('./package.json');

module.exports = {
    plugins: [
        'plugins/markdown',
        'jsdoc-custom-plugins/better-docs/typedef-import.cjs',
        'jsdoc-custom-plugins/better-docs/typescript/index.cjs'
    ],
    markdown: {
        idInHeadings: true
    },
    templates: {
        default: {
            includeDate: false,
            outputSourceFiles: false,
            externalSourceLinks: {
                urlPrefix: `${pkg.repository.url}/blob/v${pkg.version}/src/`
            }
        }
    },
    source: {
        includePattern: "\\.(js|ts)$",
        include: ['src/', 'README.md']
    },
    opts: {
        recurse: true,
    },
};
