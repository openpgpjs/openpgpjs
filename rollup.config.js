import { builtinModules } from 'module';
import { readFileSync } from 'fs';

import alias from '@rollup/plugin-alias';
import resolve from '@rollup/plugin-node-resolve';
import commonjs from '@rollup/plugin-commonjs';
import replace from '@rollup/plugin-replace';
import terser from '@rollup/plugin-terser';
import { wasm } from '@rollup/plugin-wasm';
import typescript from '@rollup/plugin-typescript';

// ESlint does not support JSON module imports yet, see https://github.com/eslint/eslint/discussions/15305
// import pkg from './package.json' assert { type: 'json' };
const pkg = JSON.parse(readFileSync('./package.json'));

const nodeDependencies = Object.keys(pkg.dependencies || {});
const nodeBuiltinModules = builtinModules.concat(['module']);

const wasmOptions = {
  node: { targetEnv: 'node' },
  browser: { targetEnv: 'browser', maxFileSize: undefined } // always inlline (our wasm files are small)
};

const getChunkFileName = (chunkInfo, extension) => `[name].${extension}`;

/**
 * Dynamically imported modules which expose an index file as entrypoint end up with a chunk named `index`
 * by default. We want to preserve the module name instead.
 */
const setManualChunkName = chunkId => {
  if (chunkId.includes('unbzip2-stream')) {
    return 'unbzip2-stream';
  } else if (chunkId.includes('argon2id')) {
    return 'argon2id';
  } else {
    return undefined;
  }
};

const banner =
  `/*! OpenPGP.js v${pkg.version} - ` +
  `${new Date().toISOString().split('T')[0]} - ` +
  `this is LGPL licensed code, see LICENSE/our website ${pkg.homepage} for more information. */`;

// Need to ponyfill Object.hasOwn for Safari 15.0-15.3 (used by @noble libs)
const hasOwnPonyfill = `const hasOwnPonyfill =
  typeof Object.hasOwn === 'function'
    ? Object.hasOwn
    : (obj, key) => Object.prototype.hasOwnProperty.call(Object(obj), key);`

const intro = `const globalThis = typeof window !== 'undefined' ? window : typeof global !== 'undefined' ? global : typeof self !== 'undefined' ? self : {};
${hasOwnPonyfill}`;

const terserOptions = {
  ecma: 2017,
  compress: {
    unsafe: true
  },
  output: {
    comments: '/^(?:!|#__)/',
    preserve_annotations: true
  }
};

/**
 * Modules loaded at runtime via `util.nodeRequire(...)` are not bundled,
 * so they must be either Node.js built-ins or declared in `dependencies`.
 * This plugin fails the build if that is not the case.
 */
const checkNodeRequireDependencies = () => ({
  name: 'check-node-require-dependencies',
  transform(code, id) {
    if (id.includes('node_modules')) return null;
    for (const [, requiredModule] of code.matchAll(/nodeRequire\('(.+?)'\)/g)) {
      if (!nodeBuiltinModules.includes(requiredModule) && !nodeDependencies.includes(requiredModule)) {
        this.error(`'${requiredModule}' is loaded via \`nodeRequire\` but is neither a Node.js built-in nor listed in "dependencies"`);
      }
    }
    return null;
  }
});

/**
 * Ensure a single version of each Noble lib is bundled, to minimize the final
 * browser bundle size
 */
const checkNoDuplicateNobleVersions = () => ({
  name: 'check-no-duplicate-noble-versions',
  buildStart() {
    const { packages } = JSON.parse(readFileSync('./package-lock.json'));
    const versionsByName = {};
    for (const [path, { version }] of Object.entries(packages)) {
      const name = path.match(/node_modules\/(@noble\/[^/]+)$/)?.[1];
      if (name) (versionsByName[name] ??= new Set()).add(version);
    }
    const duplicated = Object.entries(versionsByName).filter(([, versions]) => versions.size > 1);
    if (duplicated.length) {
      this.error('Multiple versions of @noble libraries found in package-lock.json: ' +
        duplicated.map(([name, versions]) => `${name} (${[...versions].join(', ')})`).join('; '));
    }
  }
});

const nodeBuild = {
  input: 'src/index.js',
  external: nodeBuiltinModules.concat(nodeDependencies),
  output: [
    { file: 'dist/node/openpgp.cjs', format: 'cjs', name: pkg.name, banner, intro },
    { file: 'dist/node/openpgp.min.cjs', format: 'cjs', name: pkg.name, banner, intro, plugins: [terser(terserOptions)], sourcemap: true },
    { file: 'dist/node/openpgp.mjs', format: 'es', banner, intro },
    { file: 'dist/node/openpgp.min.mjs', format: 'es', banner, intro, plugins: [terser(terserOptions)], sourcemap: true }
  ].map(options => ({ ...options, inlineDynamicImports: true })),
  plugins: [
    checkNodeRequireDependencies(),
    resolve(),
    typescript({
      compilerOptions: { outDir: './dist/node' }, // temporary output location, needed to avoid js files being overwritten under `src`
      rootDir: 'src' // ignore .ts files outside of src folder
    }),
    commonjs(),
    replace({
      'OpenPGP.js VERSION': `OpenPGP.js ${pkg.version}`
    }),
    wasm(wasmOptions.node)
  ]
};

const fullBrowserBuild = {
  input: 'src/index.js',
  external: nodeBuiltinModules.concat(nodeDependencies),
  output: [
    { file: 'dist/openpgp.js', format: 'iife', name: pkg.name, banner, intro },
    { file: 'dist/openpgp.min.js', format: 'iife', name: pkg.name, banner, intro, plugins: [terser(terserOptions)], sourcemap: true },
    { file: 'dist/openpgp.mjs', format: 'es', banner, intro },
    { file: 'dist/openpgp.min.mjs', format: 'es', banner, intro, plugins: [terser(terserOptions)], sourcemap: true }
  ].map(options => ({ ...options, inlineDynamicImports: true })),
  plugins: [
    checkNoDuplicateNobleVersions(),
    resolve({
      browser: true
    }),
    typescript({
      compilerOptions: { outDir: './dist' }, // temporary output location, needed to avoid js files being overwritten under `src`
      rootDir: 'src' // ignore .ts files outside of src folder
    }),
    commonjs({
      ignore: nodeBuiltinModules.concat(nodeDependencies)
    }),
    replace({
      'OpenPGP.js VERSION': `OpenPGP.js ${pkg.version}`,
      "import { createRequire } from 'module';": 'const createRequire = () => () => {}',
      'Object.hasOwn(': 'hasOwnPonyfill(',
      delimiters: ['', '']
    }),
    wasm(wasmOptions.browser)
  ]
};

const lightweightBrowserBuild = {
  input: 'src/index.js',
  external: nodeBuiltinModules.concat(nodeDependencies),
  output: [
    { entryFileNames: 'openpgp.mjs', chunkFileNames: chunkInfo => getChunkFileName(chunkInfo, 'mjs') },
    { entryFileNames: 'openpgp.min.mjs', chunkFileNames: chunkInfo => getChunkFileName(chunkInfo, 'min.mjs'), plugins: [terser(terserOptions)], sourcemap: true }
  ].map(options => ({ ...options, dir: 'dist/lightweight', manualChunks: setManualChunkName, format: 'es', banner, intro })),
  preserveEntrySignatures: 'exports-only',
  plugins: [
    resolve({
      browser: true
    }),
    typescript({
      compilerOptions: { outDir: './dist/lightweight' },
      rootDir: 'src' // ignore .ts files outside of src folder
    }),
    commonjs({
      ignore: nodeBuiltinModules.concat(nodeDependencies)
    }),
    replace({
      'OpenPGP.js VERSION': `OpenPGP.js ${pkg.version}`,
      "import { createRequire } from 'module';": 'const createRequire = () => () => {}',
      'Object.hasOwn(': 'hasOwnPonyfill(',
      delimiters: ['', '']
    }),
    wasm(wasmOptions.browser)
  ]
};

const getBrowserTestBuild = useLightweightBuild => ({
  input: 'test/unittests.js',
  output: [
    { file: 'test/lib/unittests-bundle.js', format: 'es', intro, sourcemap: true, inlineDynamicImports: true }
  ],
  external: nodeBuiltinModules.concat(nodeDependencies),
  plugins: [
    alias({
      entries: {
        openpgp: `./dist/${useLightweightBuild ? 'lightweight/' : ''}openpgp.mjs`
      }
    }),
    resolve({
      browser: true
    }),
    typescript({
      compilerOptions: { outDir: './test/lib' }
    }),
    commonjs({
      ignore: nodeBuiltinModules.concat(nodeDependencies)
    }),
    replace({
      "import { createRequire } from 'module';": 'const createRequire = () => () => {}',
      'Object.hasOwn(': 'hasOwnPonyfill(',
      delimiters: ['', '']
    }),
    wasm(wasmOptions.browser)
  ]
});

/**
 * Rollup CLI supports custom options; their name must start with `config`,
 * e.g. see `--configDebug` example at
 * https://rollupjs.org/command-line-interface/#configuration-files
 *
 * The custom options we support are:
 * - "config-build-only": 'dist'|'node'|'lightweight'|'test'|string - to specify a build target;
 *               defaults to 'dist', which does not build tests;
 * - "config-test-lightweight-build": Boolean - in the context of building browser tests,
 *               whether the lightweight build should be included instead of the standard one
 */
export default commandLineArgs => Object.assign([
  nodeBuild,
  fullBrowserBuild,
  lightweightBrowserBuild,
  getBrowserTestBuild(commandLineArgs['config-test-lightweight-build'])
].filter(rollupConfig => {
  rollupConfig.output = rollupConfig.output.filter(output => {
    return (output.file || output.dir + '/' + output.entryFileNames).includes(
      commandLineArgs['config-build-only'] || 'dist' // Don't build test bundle by default.
    );
  });
  return rollupConfig.output.length;
}), {
  allow_empty: true // Fake option to trick rollup into accepting empty config array when filtered above.
});
