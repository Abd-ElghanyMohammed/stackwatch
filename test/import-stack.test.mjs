import { test } from 'node:test';
import assert from 'node:assert/strict';

import { parseManifest, detectManifestFormat, lowestVersion, manifestToStackEntries } from '../src/core/import-stack.mjs';

const packageJson = JSON.stringify({
  name: 'acme-web',
  dependencies: {
    react: '19.3.1',
    '@react-three/fiber': '^9.8.2',
    three: '~0.187.0',
    lodash: '^4.17.21',
    'some-private-lib': 'file:../libs/private',
    'left-pad': 'workspace:*',
  },
  devDependencies: {
    vite: '^8.4.2',
    react: '19.3.1',
  },
});

const requirements = `# production deps
fastapi>=0.115.0
uvicorn[standard]>=0.30
jinja2==3.1.4
python-multipart==0.0.9 ; python_version >= "3.11"
httpx
-r base.txt
--index-url https://example.com/simple
some-internal-pkg>=1.0
`;

const composerJson = JSON.stringify({
  require: { php: '^8.2', 'laravel/framework': '^10.10', 'ext-mbstring': '*', 'symfony/http-kernel': '^6.4' },
  'require-dev': { 'phpunit/phpunit': '^10.0' },
});

const gemfileLock = `GEM
  remote: https://rubygems.org/
  specs:
    rails (7.1.3.2)
      actionpack (= 7.1.3.2)
    rspec (3.13.0)

PLATFORMS
  ruby

DEPENDENCIES
  rails (~> 7.1)
`;

const goMod = `module example.com/svc

go 1.22

require (
	github.com/gin-gonic/gin v1.9.1
	golang.org/x/crypto v0.21.0
)
`;

test('lowestVersion reads the version a range allows at minimum', () => {
  assert.equal(lowestVersion('^19.3.1'), '19.3.1');
  assert.equal(lowestVersion('~0.187.0'), '0.187.0');
  assert.equal(lowestVersion('>=0.115.0'), '0.115.0');
  assert.equal(lowestVersion('==3.1.4'), '3.1.4');
  assert.equal(lowestVersion('~=1.2.3'), '1.2.3');
  assert.equal(lowestVersion('1.2.3'), '1.2.3');
  assert.equal(lowestVersion('v1.9.1'), '1.9.1');
  assert.equal(lowestVersion('npm:other-pkg@2.0.0'), '2.0.0');
  assert.equal(lowestVersion('>= 4.0.0 < 5.0.0'), '4.0.0');
  assert.equal(lowestVersion('*'), null);
  assert.equal(lowestVersion('latest'), null);
  assert.equal(lowestVersion('workspace:*'), null);
  assert.equal(lowestVersion('file:../x'), null);
  assert.equal(lowestVersion(''), null);
});

test('detects the manifest format from the filename', () => {
  assert.equal(detectManifestFormat('', 'package.json'), 'npm');
  assert.equal(detectManifestFormat('', 'requirements.txt'), 'pypi');
  assert.equal(detectManifestFormat('', 'composer.json'), 'packagist');
  assert.equal(detectManifestFormat('', 'Gemfile.lock'), 'rubygems');
  assert.equal(detectManifestFormat('', 'go.mod'), 'go');
  assert.equal(detectManifestFormat('', 'pom.xml'), 'maven');
});

test('detects the format from the contents when the name is unknown', () => {
  assert.equal(detectManifestFormat(packageJson, 'upload.txt'), 'npm');
  assert.equal(detectManifestFormat(composerJson, 'upload.txt'), 'packagist');
  assert.equal(detectManifestFormat(gemfileLock, 'upload.txt'), 'rubygems');
  assert.equal(detectManifestFormat(goMod, 'upload.txt'), 'go');
  assert.equal(detectManifestFormat(requirements, 'upload.txt'), 'pypi');
  assert.equal(detectManifestFormat('just some prose', 'notes.txt'), null);
});

test('imports package.json, keeps versions, skips local dependencies', () => {
  const result = parseManifest(packageJson, 'package.json');
  assert.equal(result.format, 'npm');
  assert.equal(result.project, 'acme-web');
  const byId = Object.fromEntries(result.entries.map((e) => [e.techId, e]));
  assert.equal(byId.react.version, '19.3.1');
  assert.equal(byId.vite.version, '8.4.2', 'a caret range imports its floor');
  assert.equal(byId.three.version, '0.187.0');
  assert.equal(byId['react-three-fiber'].version, '9.8.2', 'scoped packages resolve through the catalog');
  assert.equal(byId.lodash.version, '4.17.21');
  assert.equal(result.entries.filter((e) => e.techId === 'react').length, 1, 'a dependency listed twice appears once');
  assert.ok(result.ignored.some((i) => i.startsWith('some-private-lib')), 'local path dependencies are reported, not silently dropped');
  assert.ok(result.ignored.some((i) => i.startsWith('left-pad')), 'workspace dependencies are ignored');
  assert.deepEqual(manifestToStackEntries(result).includes('react@19.3.1'), true);
});

test('imports requirements.txt with extras, markers and comments', () => {
  const result = parseManifest(requirements, 'requirements.txt');
  assert.equal(result.format, 'pypi');
  const byId = Object.fromEntries(result.entries.map((e) => [e.techId, e]));
  assert.equal(byId.fastapi.version, '0.115.0');
  assert.equal(byId.uvicorn.version, '0.30', 'extras are stripped');
  assert.equal(byId.jinja2.version, '3.1.4');
  assert.equal(byId['python-multipart'].version, '0.0.9', 'environment markers are stripped');
  assert.equal(byId.httpx.version, null, 'an unpinned package still imports, without a version');
  assert.ok(result.unmatched.some((u) => u.name === 'some-internal-pkg'));
  assert.ok(!result.entries.some((e) => /base|index-url/.test(e.techId)), 'pip flags are not treated as packages');
});

test('imports composer.json and skips platform requirements', () => {
  const result = parseManifest(composerJson, 'composer.json');
  assert.equal(result.format, 'packagist');
  const byId = Object.fromEntries(result.entries.map((e) => [e.techId, e]));
  assert.equal(byId.laravel.version, '10.10');
  assert.equal(byId.symfony.version, '6.4');
  assert.ok(result.ignored.some((i) => i.startsWith('php')), 'php itself is not a package to watch');
  assert.ok(result.ignored.some((i) => i.startsWith('ext-')));
});

test('imports Gemfile.lock from the specs block only', () => {
  const result = parseManifest(gemfileLock, 'Gemfile.lock');
  assert.equal(result.format, 'rubygems');
  const rails = result.entries.find((e) => e.techId === 'rails');
  assert.ok(rails, 'rails should be recognised');
  assert.equal(rails.version, '7.1.3.2');
  assert.equal(result.entries.length, 1, 'transitive and platform sections are not imported as direct dependencies');
});

test('imports go.mod requirements even when the catalog has no Go entries', () => {
  const result = parseManifest(goMod, 'go.mod');
  assert.equal(result.format, 'go');
  assert.equal(result.entries.length, 0);
  assert.equal(result.unmatched.length, 2);
  assert.ok(result.unmatched.some((u) => u.name === 'github.com/gin-gonic/gin'));
});

test('a malformed file returns an error instead of throwing', () => {
  const broken = parseManifest('{ not json', 'package.json');
  assert.match(broken.error, /Could not read this file/);
  assert.deepEqual(broken.entries, []);

  const unknown = parseManifest('hello world', 'notes.txt');
  assert.match(unknown.error, /Unrecognised file/);

  const pom = parseManifest('<project></project>', 'pom.xml');
  assert.match(pom.error, /not supported yet/);

  const emptyJson = parseManifest('{"name":"x"}', 'package.json');
  assert.match(emptyJson.error, /No dependencies found/);
});

test('an import never produces a duplicate technology chip', () => {
  const result = parseManifest(packageJson, 'package.json');
  const ids = result.entries.map((e) => e.techId);
  assert.equal(new Set(ids).size, ids.length);
});
