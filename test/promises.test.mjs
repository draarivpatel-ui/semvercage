import test from 'node:test';
import assert from 'node:assert/strict';
import { auditLockfile, auditPackageJson, auditSpecifier, satisfies } from '../src/index.mjs';

const SHA512 = 'sha512-' + 'A'.repeat(86) + '==';
const REGISTRY = 'https://registry.npmjs.org/';

function entry(path, extra = {}) {
  return { version: '1.0.0', resolved: REGISTRY + path, integrity: SHA512, ...extra };
}

function lock(packages, extra = {}) {
  return { lockfileVersion: 3, packages: { '': {}, ...packages }, ...extra };
}

function codes(report) {
  return report.findings.map((finding) => finding.code.slice('SEMVERCAGE_'.length));
}

for (const policy of ['strict', 'balanced', 'ci']) {
  test('a lockfile of ordinary project size passes under ' + policy, () => {
    const packages = {};
    for (let index = 0; index < 2000; index += 1) {
      packages['node_modules/pkg' + index] = entry('pkg' + index + '/-/pkg' + index + '-1.0.0.tgz', { license: 'MIT', engines: { node: '>=18' } });
    }
    const text = JSON.stringify(lock(packages), null, 2);
    assert.ok(text.length > 500000);
    const report = auditLockfile(text, policy);
    assert.deepEqual(report.findings, []);
    assert.equal(report.packageCount, 2000);
  });
}

test('oversized keys and nested legacy paths are reported and stay fast', () => {
  const children = Object.fromEntries(Array.from({ length: 5000 }, (_, index) => ['p' + index, {}]));
  const long = auditLockfile(lock({}, { dependencies: { ['a'.repeat(100000)]: { dependencies: children } } }));
  assert.deepEqual(codes(long), ['OBJECT_BREADTH_EXCEEDED']);
  const nested = auditLockfile(lock({}, { dependencies: { ['a'.repeat(1020)]: { dependencies: children } } }));
  assert.equal(nested.ok, false);
  assert.ok(nested.findings.length < 10);
});

for (const [label, path, url, matches] of [
  ['same name', 'node_modules/foo', 'foo/-/foo-1.0.0.tgz', true],
  ['same scoped name', 'node_modules/@a/foo', '@a/foo/-/foo-1.0.0.tgz', true],
  ['same scoped name with an encoded slash', 'node_modules/@a/foo', '@a%2ffoo/-/foo-1.0.0.tgz', true],
  ['another scope', 'node_modules/@a/foo', '@b/foo/-/foo-1.0.0.tgz', false],
  ['a scoped package for an unscoped name', 'node_modules/foo', '@b/foo/-/foo-1.0.0.tgz', false],
  ['another package directory', 'node_modules/foo', 'bar/-/foo-1.0.0.tgz', false],
  ['another package with an encoded separator', 'node_modules/foo', 'bar/%2d/bar-1.0.0.tgz', false]
]) {
  test('tarball URL package identity, ' + label, () => {
    const report = auditLockfile(lock({ [path]: entry(url) }));
    assert.deepEqual(codes(report), matches ? [] : ['LOCKFILE_PACKAGE_NAME_MISMATCH']);
  });
}

test('tarball URL package identity works below a registry path prefix', () => {
  const report = auditLockfile(lock({
    'node_modules/foo': { version: '1.0.0', resolved: 'https://npm.example.com/api/npm/all/foo/-/foo-1.0.0.tgz', integrity: SHA512 }
  }), { trustedRegistries: ['npm.example.com'] });
  assert.deepEqual(report.findings, []);
});

test('tarball URL package identity covers entries found only in the legacy summary', () => {
  const report = auditLockfile(lock({}, { lockfileVersion: 2, dependencies: { foo: entry('bar/-/bar-1.0.0.tgz') } }));
  assert.deepEqual(codes(report), ['LOCKFILE_PACKAGE_NAME_MISMATCH']);
});

test('npm workspace entries pass in v2 and v3 lockfiles', () => {
  const packages = {
    'node_modules/tool': { resolved: 'packages/tool', link: true },
    'packages/tool': { version: '1.0.0', dependencies: { foo: '^1.0.0' } },
    'packages/unversioned': { name: 'unversioned' }
  };
  assert.deepEqual(auditLockfile(lock(packages)).findings, []);
  const legacy = { tool: { version: 'file:packages/tool', requires: { foo: '^1.0.0' } } };
  assert.deepEqual(auditLockfile(lock(packages, { lockfileVersion: 2, dependencies: legacy })).findings, []);
});

test('workspace handling does not relax remote or installed entries', () => {
  const linkUrl = auditLockfile(lock({ 'node_modules/foo': { link: true, resolved: 'http://example.com/foo.tgz' } }));
  assert.equal(linkUrl.ok, false);
  const folderUrl = auditLockfile(lock({ 'packages/foo': { version: '1.0.0', resolved: REGISTRY + 'foo/-/foo-1.0.0.tgz' } }));
  assert.deepEqual(codes(folderUrl), ['LOCKFILE_MISSING_INTEGRITY']);
  const windowsPath = auditLockfile(lock({ 'node_modules\\foo': { version: '1.0.0' } }));
  assert.equal(windowsPath.ok, false);
  const legacyOnly = auditLockfile(lock({ 'node_modules/foo': entry('foo/-/foo-1.0.0.tgz') }, { lockfileVersion: 2, dependencies: { foo: { version: 'file:foo' } } }));
  assert.ok(codes(legacyOnly).includes('LOCKFILE_VERSION_MISMATCH'));
});

test('npm aliases pass in the v2 legacy summary only when declared', () => {
  const aliased = entry('foo/-/foo-1.0.0.tgz', { name: 'foo' });
  const legacy = { other: entry('foo/-/foo-1.0.0.tgz', { version: 'npm:foo@1.0.0' }) };
  const declared = lock({ '': { dependencies: { other: 'npm:foo@1.0.0' } }, 'node_modules/other': aliased }, { lockfileVersion: 2, dependencies: legacy });
  assert.deepEqual(auditLockfile(declared).findings, []);
  const undeclared = lock({ 'node_modules/other': aliased }, { lockfileVersion: 2, dependencies: legacy });
  assert.equal(auditLockfile(undeclared).ok, false);
});

test('two packages may use one alias name for different targets', () => {
  const report = auditLockfile(lock({
    'node_modules/a': entry('a/-/a-1.0.0.tgz', { dependencies: { alias: 'npm:foo@1.0.0' } }),
    'node_modules/b': entry('b/-/b-1.0.0.tgz', { dependencies: { alias: 'npm:bar@1.0.0' } }),
    'node_modules/alias': entry('foo/-/foo-1.0.0.tgz', { name: 'foo' }),
    'node_modules/b/node_modules/alias': entry('bar/-/bar-1.0.0.tgz', { name: 'bar' })
  }));
  assert.deepEqual(report.findings, []);
});

for (const integrity of ['sha512-' + 'A'.repeat(88), 'sha1-' + 'A'.repeat(28), 'constructor-A', 'toString-']) {
  test('integrity that no digest can have is malformed ' + integrity.slice(0, 16), () => {
    const report = auditLockfile(lock({ 'node_modules/foo': entry('foo/-/foo-1.0.0.tgz', { integrity }) }), { requireIntegrity: false });
    assert.deepEqual(codes(report), ['LOCKFILE_MALFORMED_INTEGRITY']);
  });
}

test('a non HTTPS URL still gets the address and registry findings', () => {
  const report = auditLockfile(lock({ 'node_modules/foo': { version: '1.0.0', resolved: 'http://192.0.2.1/foo/-/foo-1.0.0.tgz', integrity: SHA512 } }));
  assert.deepEqual(codes(report), ['LOCKFILE_NON_HTTPS_RESOLVED', 'LOCKFILE_IP_LITERAL_RESOLVED', 'LOCKFILE_UNTRUSTED_REGISTRY']);
});

test('credentials found only by URL parsing are flagged and redacted', () => {
  const report = auditLockfile(lock({ 'node_modules/foo': { version: '1.0.0', resolved: 'http:/user:pass@registry.npmjs.org/foo/-/foo-1.0.0.tgz', integrity: SHA512 } }), { requireHttps: false });
  assert.deepEqual(codes(report), ['LOCKFILE_CREDENTIALS_RESOLVED']);
  assert.equal(JSON.stringify(report).includes('user:pass'), false);
});

test('npm override syntax is understood', () => {
  const report = auditPackageJson({
    dependencies: { foo: '^1.0.0' },
    overrides: { foo: '$foo', 'bar@^2.0.0': '2.0.1', '@scope/name@3': { '.': '3.1.0', child: '1.0.0' } }
  });
  assert.deepEqual(report.findings, []);
});

test('yarn resolution paths are understood', () => {
  const report = auditPackageJson({
    resolutions: { '**/foo': '1.0.0', 'parent/bar': '1.0.0', 'parent/**/@scope/baz': '1.0.0', '@scope/a/b': '1.0.0', 'qux@npm:^1.0.0': '1.0.1' }
  });
  assert.deepEqual(report.findings, []);
});

test('override values and target names are still audited', () => {
  assert.ok(codes(auditPackageJson({ overrides: { foo: '$missing' } })).includes('SPEC_INVALID_RANGE'));
  assert.ok(codes(auditPackageJson({ overrides: { 'foo@1': { '.': '*' } } })).includes('SPEC_UNPINNED_WILDCARD'));
  assert.ok(codes(auditPackageJson({ overrides: { '.': '1.0.0' } })).includes('SPEC_INVALID_PACKAGE_NAME'));
  assert.ok(codes(auditPackageJson({ resolutions: { '**/internal-tool': '1.0.0' } })).includes('SPEC_PRIVATE_NAME_CONFUSION'));
  assert.ok(codes(auditPackageJson({ resolutions: { 'parent/foo': 'latest' } })).includes('SPEC_UNPINNED_DIST_TAG'));
});

for (const [specifier, code] of [
  ['./local', 'SPEC_LOCAL_PATH'],
  ['../local', 'SPEC_LOCAL_PATH'],
  ['/srv/local', 'SPEC_LOCAL_PATH'],
  ['~/local', 'SPEC_LOCAL_PATH'],
  ['owner/repo#semver:^1.0.0', 'SPEC_HOSTING_SHORTHAND'],
  ['git+file:///srv/repo', 'SPEC_GIT_TRANSPORT'],
  ['beta', 'SPEC_UNPINNED_DIST_TAG']
]) {
  test('specifier gets its own finding code ' + specifier, () => {
    assert.deepEqual(codes(auditSpecifier('sample', specifier)), [code]);
  });
}

test('package.json text with a byte order mark is read like npm reads it', () => {
  assert.equal(auditPackageJson('\ufeff{"name":"sample"}').ok, true);
});

test('includePrerelease keeps the next version line out of caret, tilde and X ranges', () => {
  const options = { includePrerelease: true };
  for (const [version, range] of [['2.0.0-alpha', '^1.2.3'], ['1.3.0-alpha', '~1.2.3'], ['2.0.0-0', '1.x'], ['3.0.0-rc.1', '1.0.0 - 2'], ['2.0.0-rc.1', '<2']]) {
    assert.equal(satisfies(version, range, options), false, version + ' ' + range);
  }
  assert.equal(satisfies('1.9.0-alpha', '^1.2.3', options), true);
  assert.equal(satisfies('2.0.0-alpha', '<2.0.0', options), true);
});
