// Tests for coverage-lib.mjs and coverage-check.mjs.
//   node --test --experimental-test-coverage --test-coverage-lines=100 --test-coverage-branches=100 \
//     --test-coverage-functions=100 scripts/coverage-check.test.mjs
// (scripts/coverage.sh runs exactly this first.) Gate: 100% lines, branches, functions of both script files.
// Branch -> test table: docs/architecture/logic/coverage-check.md
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  floor2, validateReport, validateBaseline, parseReport, pathProblems, findExclusions, analyze, entryOf, nextBaseline,
  formatTable, listSources, run,
} from './coverage-lib.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.join(HERE, 'coverage-check.mjs');
const ROOT = '/repo/cli-rs';

/** llvm-cov export document. spec: { 'src/a.rs': [lc, lv, fc, fv, rc, rv] } */
function doc(spec) {
  const files = Object.entries(spec).map(([name, [lc, lv, fc, fv, rc, rv]]) => ({
    filename: `${ROOT}/${name}`,
    summary: { lines: { count: lc, covered: lv }, functions: { count: fc, covered: fv }, regions: { count: rc, covered: rv } },
  }));
  return { data: [{ files }] };
}
const measuredOf = (spec) => parseReport(doc(spec), ROOT);
const metric = (percent, missed) => ({ percent, missed });
const entry = (l, f, r) => ({ lines: l, functions: f, regions: r, complete: [l, f, r].every((m) => m.missed === 0) });
const HALF = [10, 5, 4, 2, 20, 10]; // 50% lines (5 missed), 50% functions (2), 50% regions (10)
const FULL = [10, 10, 4, 4, 20, 20];
const HALF_ENTRY = entry(metric(50, 5), metric(50, 2), metric(50, 10));
const FULL_ENTRY = entry(metric(100, 0), metric(100, 0), metric(100, 0));
const baselineOf = (files, unmeasured = {}) => ({ files, unmeasured });

// ---------- floor2 / validate / parse ----------

test('floor2 rounds down to 2 decimals and tolerates float noise', () => {
  assert.equal(floor2(74.239), 74.23);
  assert.equal(floor2(100), 100);
  assert.equal(floor2((2 / 3) * 100), 66.66);
  assert.equal(floor2(0.29 * 100), 29);
});

test('validateReport accepts a well formed report', () => {
  assert.deepEqual(validateReport(doc({ 'src/a.rs': HALF })), []);
});

test('validateReport rejects wrong top-level shapes', () => {
  for (const bad of [null, [], 'x', {}, { data: [] }, { data: [null] }, { data: [{}] }, { data: [{ files: 'x' }] }]) {
    assert.equal(validateReport(bad).length, 1);
  }
});

test('validateReport rejects a report with more than one data entry', () => {
  const one = doc({ 'src/a.rs': HALF }).data[0];
  assert.match(validateReport({ data: [one, one] }).join(), /exactly one data entry/);
});

test('validateReport rejects a file without filename or summary', () => {
  assert.match(validateReport({ data: [{ files: [null, { filename: 1, summary: {} }, { filename: 'a' }] }] }).join('\n'), /file #0.*file #1.*file #2/s);
});

test('validateReport rejects missing, negative, fractional, string, null and inverted counts', () => {
  const mk = (lines) => ({ data: [{ files: [{ filename: 'a.rs', summary: { lines, functions: { count: 1, covered: 1 }, regions: { count: 1, covered: 1 } } }] }] });
  for (const bad of [undefined, null, {}, { count: 1 }, { count: 1, covered: '1' }, { count: -1, covered: -1 }, { count: 1.5, covered: 1 }, { count: 1, covered: 2 }, { count: 1, covered: null }]) {
    assert.match(validateReport(mk(bad)).join('\n'), /a\.rs: summary\.lines needs integers/);
  }
});

test('validateBaseline accepts a well formed baseline', () => {
  assert.deepEqual(validateBaseline(baselineOf({ 'src/a.rs': HALF_ENTRY, 'src/b.rs': FULL_ENTRY }, { 'build.rs': 'why' })), []);
});

test('validateBaseline rejects wrong top-level shapes and unknown keys', () => {
  for (const bad of [null, [], 'x', {}, { files: {} }, { files: [], unmeasured: {} }, { files: {}, unmeasured: [] }]) {
    assert.equal(validateBaseline(bad).length, 1);
  }
  assert.match(validateBaseline({ files: {}, unmeasured: {}, extra: 1 }).join(), /unknown top-level key "extra"/);
});

test('validateBaseline does not mistake an inherited name for a file in both sections', () => {
  assert.deepEqual(validateBaseline({ files: {}, unmeasured: { constructor: 'a reason' } }), []);
});

test('validateBaseline rejects bad unmeasured reasons and a file in both sections', () => {
  const errs = validateBaseline({ files: { 'a.rs': FULL_ENTRY }, unmeasured: { 'a.rs': 'why', 'b.rs': '  ', 'c.rs': 3 } }).join('\n');
  assert.match(errs, /a\.rs: listed both/);
  assert.match(errs, /unmeasured b\.rs: needs a non-empty reason/);
  assert.match(errs, /unmeasured c\.rs: needs a non-empty reason/);
});

test('validateBaseline rejects malformed entries: null, string, {}, true, misspelled key, extra key', () => {
  for (const bad of [null, 'x', {}, true, { ...HALF_ENTRY, lnes: metric(1, 1) }, { ...HALF_ENTRY, extra: 1 }]) {
    assert.match(validateBaseline(baselineOf({ 'a.rs': bad })).join(), /a\.rs: entry must have exactly/);
  }
});

test('validateBaseline rejects malformed metrics', () => {
  const bad = (m) => validateBaseline(baselineOf({ 'a.rs': { ...FULL_ENTRY, lines: m } })).join();
  assert.match(bad(null), /lines must have exactly percent and missed/);
  assert.match(bad({ percent: 1 }), /lines must have exactly percent and missed/);
  assert.match(bad({ percent: 'x', missed: 0 }), /lines\.percent must be a number from 0 to 100/);
  assert.match(bad({ percent: NaN, missed: 0 }), /lines\.percent must be a number/);
  assert.match(bad({ percent: 101, missed: 0 }), /lines\.percent must be a number/);
  assert.match(bad({ percent: -1, missed: 0 }), /lines\.percent must be a number/);
  assert.match(bad({ percent: 50, missed: -1 }), /lines\.missed must be a non-negative integer/);
  assert.match(bad({ percent: 50, missed: 1.5 }), /lines\.missed must be a non-negative integer/);
});

test('validateBaseline rejects a non-boolean complete flag and one that contradicts the missed counts', () => {
  assert.match(validateBaseline(baselineOf({ 'a.rs': { ...FULL_ENTRY, complete: 'yes' } })).join(), /complete must be true or false/);
  assert.match(validateBaseline(baselineOf({ 'a.rs': { ...FULL_ENTRY, complete: false } })).join(), /complete is false but the recorded missed counts say true/);
  assert.match(validateBaseline(baselineOf({ 'a.rs': { ...HALF_ENTRY, complete: true } })).join(), /complete is true but the recorded missed counts say false/);
});

test('parseReport makes paths relative and records count, covered, missed and floored percent', () => {
  const m = measuredOf({ 'src/a.rs': [3, 1, 3, 2, 20, 10] });
  assert.deepEqual(m['src/a.rs'].lines, { count: 3, covered: 1, missed: 2, percent: 33.33 });
  assert.equal(m['src/a.rs'].functions.percent, 66.66);
});

test('parseReport treats a metric with zero items as 100%', () => {
  const m = measuredOf({ 'src/empty.rs': [0, 0, 0, 0, 0, 0] });
  assert.equal(m['src/empty.rs'].lines.percent, 100);
  assert.equal(m['src/empty.rs'].regions.missed, 0);
});

test('pathProblems finds report paths outside the root and the same file listed twice', () => {
  const summary = doc({ a: HALF }).data[0].files[0].summary;
  const files = [`${ROOT}/src/a.rs`, '/other/x.rs', `${ROOT}/src/../src/a.rs`].map((filename) => ({ filename, summary }));
  const problems = pathProblems({ data: [{ files }] }, ROOT);
  assert.deepEqual(problems, ['report file outside the root: ../../other/x.rs', 'report lists src/a.rs more than once']);
  assert.deepEqual(pathProblems(doc({ 'src/a.rs': HALF }), ROOT), []);
});

test('parseReport keeps files named __proto__ and constructor as ordinary entries', () => {
  const m = measuredOf({ __proto__x: HALF });
  const evil = parseReport({ data: [{ files: [{ filename: `${ROOT}/__proto__`, summary: doc({ a: HALF }).data[0].files[0].summary }, { filename: `${ROOT}/constructor`, summary: doc({ a: FULL }).data[0].files[0].summary }] }] }, ROOT);
  assert.deepEqual(Object.keys(evil), ['__proto__', 'constructor']);
  assert.equal(evil.constructor.lines.missed, 0);
  assert.equal(Object.keys(m).length, 1);
});

test('findExclusions reports every coverage-exclusion annotation with its line', () => {
  const text = ['fn ok() {}', '#[coverage(off)]', '#![coverage(off)]', '#[cfg(coverage)]', '#[cfg(not(coverage))]', '#[cfg_attr(coverage, coverage(off))]', '#[cfg(coverage_nightly)]', '#[cfg(test)]', '// cfg(coveragex)'].join('\n');
  assert.deepEqual(findExclusions(text).map((x) => x.split(':')[0]), ['line 2', 'line 3', 'line 4', 'line 5', 'line 6', 'line 7']);
  assert.deepEqual(findExclusions('let coverage = 1; // coverage report'), []);
});

// ---------- analyze ----------

const quiet = { regressions: [], improved: [], added: [], removed: [], unlisted: [], gone: [], nowMeasured: [], missing: [] };

test('analyze: an exact match is clean', () => {
  const r = analyze(measuredOf({ 'src/a.rs': HALF }), baselineOf({ 'src/a.rs': HALF_ENTRY }), ['src/a.rs']);
  assert.deepEqual(r, quiet);
});

test('analyze: below the percentage floor is a regression', () => {
  const r = analyze(measuredOf({ 'src/a.rs': HALF }), baselineOf({ 'src/a.rs': entry(metric(60, 5), metric(50, 2), metric(50, 10)) }), ['src/a.rs']);
  assert.match(r.regressions.join(), /lines 50\.00% is below its floor 60\.00%/);
  assert.equal(r.regressions.length, 1);
});

test('analyze: more missed than recorded is a regression even when the percentage rose (dilution)', () => {
  const m = measuredOf({ 'src/a.rs': [100, 90, 4, 2, 20, 10] }); // 90% lines, 10 missed
  const r = analyze(m, baselineOf({ 'src/a.rs': entry(metric(80, 5), metric(50, 2), metric(50, 10)) }), ['src/a.rs']);
  assert.match(r.regressions.join(), /lines misses 10, more than the recorded 5/);
  assert.deepEqual(r.improved, []); // a rising percentage never excuses more missed
});

test('analyze: a better measurement makes the baseline stale (missed fewer, or higher percentage)', () => {
  const r = analyze(measuredOf({ 'src/a.rs': FULL }), baselineOf({ 'src/a.rs': HALF_ENTRY }), ['src/a.rs']);
  assert.equal(r.improved.length, 3);
  assert.match(r.improved[0], /src\/a\.rs: lines improved to 100\.00% \(0 missed\), baseline has 50\.00% \(5 missed\)/);
  assert.deepEqual(r.regressions, []);
});

test('analyze: a complete file that is not fully 100% is a regression', () => {
  const r = analyze(measuredOf({ 'src/a.rs': HALF }), baselineOf({ 'src/a.rs': { ...FULL_ENTRY } }), ['src/a.rs']);
  assert.match(r.regressions.join('\n'), /marked complete but lines, functions and regions are not all 100%/);
});

test('analyze: a measured file missing from the baseline is added; a baselined file not measured is removed', () => {
  const r = analyze(measuredOf({ 'src/new.rs': HALF }), baselineOf({ 'src/gone.rs': HALF_ENTRY }), ['src/new.rs']);
  assert.deepEqual(r.added, ['src/new.rs']);
  assert.deepEqual(r.removed, ['src/gone.rs']);
});

test('analyze: a file on disk that is neither measured nor listed as unmeasured is unlisted', () => {
  const r = analyze(measuredOf({}), baselineOf({}, { 'build.rs': 'why' }), ['build.rs', 'src/mod_only.rs']);
  assert.deepEqual(r.unlisted, ['src/mod_only.rs']);
});

test('analyze: an unmeasured entry that is gone from disk or now measured is flagged', () => {
  const r = analyze(measuredOf({ 'src/now.rs': HALF }), baselineOf({ 'src/now.rs': HALF_ENTRY }, { 'src/now.rs': 'old reason', 'src/vanished.rs': 'why' }), ['src/now.rs']);
  assert.deepEqual(r.gone, ['src/vanished.rs']);
  assert.deepEqual(r.nowMeasured, ['src/now.rs']);
});

test('analyze: an unmeasured entry still on disk and still unmeasured is clean', () => {
  assert.deepEqual(analyze(measuredOf({}), baselineOf({}, { 'build.rs': 'why' }), ['build.rs']), quiet);
});

test('analyze: a NaN percentage or missed count is a regression, never a pass', () => {
  const nan = measuredOf({ 'src/a.rs': HALF });
  nan['src/a.rs'].lines.percent = NaN;
  nan['src/a.rs'].functions.missed = NaN;
  const r = analyze(nan, baselineOf({ 'src/a.rs': HALF_ENTRY }), ['src/a.rs']);
  assert.match(r.regressions.join('\n'), /lines NaN% is below its floor 50\.00%/);
  assert.match(r.regressions.join('\n'), /functions misses NaN, more than the recorded 2/);
  assert.equal(r.regressions.length, 2);
});

test('analyze: a percent-only gain (same missed count) makes the baseline stale', () => {
  const m = measuredOf({ 'src/a.rs': [8, 3, 4, 2, 20, 10] }); // 37.5% lines, still 5 missed
  const r = analyze(m, baselineOf({ 'src/a.rs': entry(metric(30, 5), metric(50, 2), metric(50, 10)) }), ['src/a.rs']);
  assert.equal(r.improved.length, 1);
  assert.match(r.improved[0], /lines improved to 37\.5/);
  assert.deepEqual(r.regressions, []);
});

test('analyze: a missed-only gain (same percentage) makes the baseline stale', () => {
  const r = analyze(measuredOf({ 'src/a.rs': HALF }), baselineOf({ 'src/a.rs': entry(metric(50, 6), metric(50, 2), metric(50, 10)) }), ['src/a.rs']);
  assert.equal(r.improved.length, 1);
  assert.match(r.improved[0], /lines improved to 50\.00% \(5 missed\)/);
  assert.deepEqual(r.regressions, []);
});

test('analyze: a measured file that is no longer on disk is reported as missing', () => {
  const r = analyze(measuredOf({ 'src/a.rs': HALF }), baselineOf({ 'src/a.rs': HALF_ENTRY }), []);
  assert.deepEqual(r.missing, ['src/a.rs']);
});

test('analyze: files named constructor and __proto__ are not mistaken for baseline entries', () => {
  const m = parseReport({ data: [{ files: [{ filename: `${ROOT}/constructor`, summary: doc({ a: HALF }).data[0].files[0].summary }] }] }, ROOT);
  const r = analyze(m, baselineOf({}, {}), ['constructor']);
  assert.deepEqual(r.added, ['constructor']);
  assert.deepEqual(r.unlisted, []);
});

test('entryOf records exact missed counts and complete only when lines, functions and regions are all 100%', () => {
  assert.deepEqual(entryOf(measuredOf({ 'a': HALF }).a), HALF_ENTRY);
  assert.deepEqual(entryOf(measuredOf({ 'a': FULL }).a), FULL_ENTRY);
  assert.equal(entryOf(measuredOf({ 'a': [10, 10, 4, 4, 20, 19] }).a).complete, false);
});

test('nextBaseline records every measured file and keeps only unmeasured entries still on disk', () => {
  const next = nextBaseline(measuredOf({ 'src/b.rs': FULL, 'src/a.rs': HALF }), baselineOf({}, { 'build.rs': 'why', 'gone.rs': 'x', 'src/a.rs': 'now measured' }), ['build.rs', 'src/a.rs', 'src/b.rs']);
  assert.deepEqual(Object.keys(next.files), ['src/a.rs', 'src/b.rs']);
  assert.deepEqual({ ...next.unmeasured }, { 'build.rs': 'why' });
});

test('formatTable prints per-file rows and a TOTAL row, percentages rounded down', () => {
  const lines = formatTable(measuredOf({ 'src/a.rs': HALF, 'src/b.rs': [3, 2, 4, 4, 20, 20] })).split('\n');
  assert.match(lines[0], /^File\s+Lines\s+Missed\s+Line%\s+Func%\s+Region%$/);
  assert.match(lines[2], /^src\/a\.rs\s+10\s+5\s+50\.00\s+50\.00\s+50\.00$/);
  assert.match(lines[3], /^src\/b\.rs\s+3\s+1\s+66\.66\s+100\.00\s+100\.00$/);
  assert.match(lines[5], /^TOTAL\s+13\s+6\s+53\.84\s+75\.00\s+75\.00$/);
});

test('formatTable of an empty report still has a header and a 100% TOTAL', () => {
  const lines = formatTable({}).split('\n');
  assert.equal(lines.length, 4);
  assert.match(lines[3], /^TOTAL\s+0\s+0\s+100\.00/);
});

// ---------- listSources ----------

function tmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}
function touch(dir, p) {
  fs.mkdirSync(path.dirname(path.join(dir, p)), { recursive: true });
  fs.writeFileSync(path.join(dir, p), '');
}

test('listSources walks every .rs file under the root except target/ and dot-directories (G1)', () => {
  const dir = tmp('covsrc-');
  try {
    for (const p of ['build.rs', 'src/main.rs', 'src/a/b.rs', 'src/notes.txt', 'tests/it.rs', 'benches/b.rs', 'crates/x/build.rs', 'crates/x/src/lib.rs', 'crates/x/tests/t.rs', 'crates/x/nested/y/src/lib.rs', 'examples/e.rs', 'target/debug/gen.rs', 'crates/x/target/gen.rs', '.claude/skills/s.rs']) touch(dir, p);
    assert.deepEqual(listSources(dir), ['benches/b.rs', 'build.rs', 'crates/x/build.rs', 'crates/x/nested/y/src/lib.rs', 'crates/x/src/lib.rs', 'crates/x/tests/t.rs', 'examples/e.rs', 'src/a/b.rs', 'src/main.rs', 'tests/it.rs']);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('listSources of a root with no Rust files is empty', () => {
  const dir = tmp('covsrc-');
  try {
    assert.deepEqual(listSources(dir), []);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('listSources refuses a symlinked directory but accepts a symlinked file', () => {
  const dir = tmp('covsrc-');
  try {
    touch(dir, 'real/a.rs');
    fs.symlinkSync(path.join(dir, 'real'), path.join(dir, 'linkdir'));
    assert.throws(() => listSources(dir), /linkdir is a symlinked directory/);
    fs.rmSync(path.join(dir, 'linkdir'));
    fs.symlinkSync(path.join(dir, 'real/a.rs'), path.join(dir, 'linkfile.rs'));
    assert.deepEqual(listSources(dir), ['linkfile.rs', 'real/a.rs']);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('listSources throws on an unreadable root', () => {
  assert.throws(() => listSources('/no/such/dir/at/all'));
});

// ---------- run ----------

const REPORT = path.join(ROOT, 'target/llvm-cov/coverage.json');
const BASELINE = path.join(ROOT, 'coverage-baseline.json');

function setup(files, spec, { unmeasured = {}, disk, rawBaseline, rawReport, sourceText = {}, newer = [], listError } = {}) {
  const sources = disk ?? [...Object.keys(spec), ...Object.keys(unmeasured)].sort();
  const fsMap = {
    [REPORT]: rawReport ?? JSON.stringify(doc(spec)),
    [BASELINE]: rawBaseline ?? JSON.stringify(baselineOf(files, unmeasured)),
  };
  for (const f of sources) fsMap[path.join(ROOT, f)] = Object.hasOwn(sourceText, f) ? sourceText[f] : 'fn main() {}';
  const out = { stdout: '', stderr: '', written: {} };
  const io = {
    readFile: (f) => {
      if (!(f in fsMap)) throw new Error(`ENOENT ${f}`);
      return fsMap[f];
    },
    writeFile: (f, s) => {
      out.written[f] = s;
    },
    stdout: (s) => {
      out.stdout += s;
    },
    stderr: (s) => {
      out.stderr += s;
    },
    listSources: () => {
      if (listError) throw new Error(listError);
      return sources;
    },
    mtimeMs: (f) => (f === REPORT ? 100 : newer.some((n) => f === path.join(ROOT, n)) ? 200 : 50),
  };
  return { io, out, fsMap };
}

test('run exits 0 on a clean pass and prints the table', () => {
  const { io, out } = setup({ 'src/a.rs': HALF_ENTRY }, { 'src/a.rs': HALF }, { unmeasured: { 'build.rs': 'why' } });
  assert.equal(run([], io, ROOT), 0);
  assert.match(out.stdout, /TOTAL/);
  assert.match(out.stdout, /coverage ratchet OK \(1 files measured, 1 unmeasured\)/);
});

test('run exits 1 and lists regressions under violations', () => {
  const { io, out } = setup({ 'src/a.rs': entry(metric(60, 5), metric(50, 2), metric(50, 10)) }, { 'src/a.rs': HALF });
  assert.equal(run([], io, ROOT), 1);
  assert.match(out.stderr, /coverage ratchet FAILED/);
  assert.match(out.stderr, /violations \(1\)/);
  assert.match(out.stderr, /lines 50\.00% is below its floor 60\.00%/);
});

test('run exits 1 for a file on disk that is neither measured nor listed (the F1 case)', () => {
  const { io, out } = setup({ 'src/a.rs': HALF_ENTRY }, { 'src/a.rs': HALF }, { disk: ['src/a.rs', 'build.rs'] });
  assert.equal(run([], io, ROOT), 1);
  assert.match(out.stderr, /build\.rs: on disk but neither measured nor listed under "unmeasured"/);
});

test('run exits 1 for a removed baseline entry and for an unmeasured entry gone from disk', () => {
  const { io, out } = setup({ 'src/a.rs': HALF_ENTRY, 'src/old.rs': HALF_ENTRY }, { 'src/a.rs': HALF }, { unmeasured: { 'src/vanished.rs': 'why' }, disk: ['src/a.rs', 'src/old.rs'] });
  assert.equal(run([], io, ROOT), 1);
  assert.match(out.stderr, /src\/old\.rs: in the baseline \(lines 50\.00% \(5 missed\).*\) but not measured/);
  assert.match(out.stderr, /src\/vanished\.rs: listed under "unmeasured" but no longer on disk/);
});

test('run exits 1 with "baseline is stale" for an improvement, a new file, and a now-measured unmeasured entry', () => {
  const { io, out } = setup({ 'src/a.rs': HALF_ENTRY }, { 'src/a.rs': FULL, 'src/new.rs': HALF, 'build.rs': FULL }, { unmeasured: { 'build.rs': 'why' } });
  assert.equal(run([], io, ROOT), 1);
  assert.match(out.stderr, /baseline is stale — run scripts\/coverage\.sh --update \(6\)/);
  assert.match(out.stderr, /src\/new\.rs: measured but not in the baseline/);
  assert.match(out.stderr, /build\.rs: listed under "unmeasured" but now measured/);
  assert.match(out.stderr, /src\/a\.rs: lines improved/);
});

test('run exits 2 on bad arguments', () => {
  const { io, out } = setup({}, {});
  assert.equal(run(['--bogus'], io, ROOT), 2);
  assert.match(out.stderr, /unknown argument: --bogus/);
  for (const flag of ['--report', '--baseline', '--root']) {
    assert.equal(run([flag], io, ROOT), 2);
    assert.match(out.stderr, new RegExp(`${flag} needs a value`));
  }
  assert.equal(run(['--prune'], io, ROOT), 2);
  assert.match(out.stderr, /--prune only makes sense with --update/);
});

test('run exits 2 when the report or the baseline cannot be read, naming each', () => {
  const { io, out, fsMap } = setup({}, {});
  delete fsMap[REPORT];
  delete fsMap[BASELINE];
  assert.equal(run([], io, ROOT), 2);
  assert.match(out.stderr, /cannot read .*coverage\.json/);
  assert.match(out.stderr, /cannot read .*coverage-baseline\.json/);
});

test('run exits 2 on invalid JSON in the baseline, also with --update, and writes nothing', () => {
  const { io, out } = setup({}, { 'src/a.rs': HALF }, { rawBaseline: '{nope' });
  assert.equal(run(['--update'], io, ROOT), 2);
  assert.match(out.stderr, /cannot read .*coverage-baseline\.json/);
  assert.deepEqual(out.written, {});
});

test('run exits 2 on a malformed baseline entry or report count instead of passing', () => {
  const bad = setup({}, { 'src/a.rs': HALF }, { rawBaseline: JSON.stringify({ files: { 'src/a.rs': null }, unmeasured: {} }) });
  assert.equal(run([], bad.io, ROOT), 2);
  assert.match(bad.out.stderr, /src\/a\.rs: entry must have exactly/);
  const rep = setup({ 'src/a.rs': HALF_ENTRY }, {}, { rawReport: JSON.stringify({ data: [{ files: [{ filename: `${ROOT}/src/a.rs`, summary: { lines: {}, functions: {}, regions: {} } }] }] }) });
  assert.equal(run([], rep.io, ROOT), 2);
  assert.match(rep.out.stderr, /summary\.lines needs integers/);
});

test('run exits 2 on an empty report and on a report path outside the root', () => {
  const empty = setup({ 'src/a.rs': HALF_ENTRY }, {});
  assert.equal(run([], empty.io, ROOT), 2);
  assert.match(empty.out.stderr, /report contains no files/);
  const outside = setup({}, {}, { rawReport: JSON.stringify({ data: [{ files: [{ filename: '/elsewhere/x.rs', summary: doc({ a: HALF }).data[0].files[0].summary }] }] }) });
  assert.equal(run([], outside.io, ROOT), 2);
  assert.match(outside.out.stderr, /report file outside the root: \.\.\/\.\.\/elsewhere\/x\.rs/);
});

test('run --update on a clean tree records exact values, adds new files, and prints each addition', () => {
  const { io, out } = setup({ 'src/a.rs': HALF_ENTRY }, { 'src/a.rs': HALF, 'src/new.rs': FULL }, { unmeasured: { 'build.rs': 'why' } });
  assert.equal(run(['--update'], io, ROOT), 0);
  const written = JSON.parse(out.written[BASELINE]);
  assert.deepEqual(written.files['src/new.rs'], FULL_ENTRY);
  assert.deepEqual(written.unmeasured, { 'build.rs': 'why' });
  assert.match(out.stdout, /added \(1\):\n {2}- src\/new\.rs: lines 100\.00% \(0 missed\)/);
  assert.match(out.stdout, /updated \(2 files, 1 unmeasured\)/);
});

test('run --update records an improvement and prints it', () => {
  const { io, out } = setup({ 'src/a.rs': HALF_ENTRY }, { 'src/a.rs': FULL });
  assert.equal(run(['--update'], io, ROOT), 0);
  assert.deepEqual(JSON.parse(out.written[BASELINE]).files['src/a.rs'], FULL_ENTRY);
  assert.match(out.stdout, /improved \(3\)/);
});

test('run --update refuses when the tree violates the baseline, writes nothing and exits 1 (the F2 case)', () => {
  const { io, out } = setup({ 'src/a.rs': entry(metric(60, 5), metric(50, 2), metric(50, 10)) }, { 'src/a.rs': HALF });
  assert.equal(run(['--update'], io, ROOT), 1);
  assert.match(out.stderr, /refusing to update: the tree violates the existing baseline; nothing written/);
  assert.match(out.stderr, /below its floor/);
  assert.deepEqual(out.written, {});
});

test('run --update refuses when a disk file is unlisted, because only a human can give the reason', () => {
  const { io, out } = setup({ 'src/a.rs': HALF_ENTRY }, { 'src/a.rs': HALF }, { disk: ['build.rs', 'src/a.rs'] });
  assert.equal(run(['--update'], io, ROOT), 1);
  assert.match(out.stderr, /build\.rs: on disk but neither measured/);
  assert.deepEqual(out.written, {});
});

test('run --update never drops an entry without --prune: not a baselined file, not an unmeasured one (the F3 case)', () => {
  const { io, out } = setup({ 'src/a.rs': HALF_ENTRY, 'src/old.rs': FULL_ENTRY }, { 'src/a.rs': HALF }, { unmeasured: { 'src/vanished.rs': 'why' }, disk: ['src/a.rs'] });
  assert.equal(run(['--update'], io, ROOT), 1);
  assert.match(out.stderr, /refusing to drop baseline entries without --prune; nothing written/);
  assert.match(out.stderr, /would be removed \(2\)/);
  assert.deepEqual(out.written, {});
});

test('run --update --prune removes entries explicitly and prints each with its old floors', () => {
  const { io, out } = setup({ 'src/a.rs': HALF_ENTRY, 'src/old.rs': FULL_ENTRY }, { 'src/a.rs': HALF }, { unmeasured: { 'src/vanished.rs': 'why' }, disk: ['src/a.rs'] });
  assert.equal(run(['--update', '--prune'], io, ROOT), 0);
  const written = JSON.parse(out.written[BASELINE]);
  assert.deepEqual(Object.keys(written.files), ['src/a.rs']);
  assert.deepEqual(written.unmeasured, {});
  assert.match(out.stdout, /removed \(2\):\n {2}- src\/old\.rs: in the baseline \(lines 100\.00% \(0 missed\)/);
});

test('run --update moves a now-measured file out of unmeasured', () => {
  const { io, out } = setup({}, { 'build.rs': FULL }, { unmeasured: { 'build.rs': 'why' } });
  assert.equal(run(['--update'], io, ROOT), 0);
  const written = JSON.parse(out.written[BASELINE]);
  assert.deepEqual(written.files['build.rs'], FULL_ENTRY);
  assert.deepEqual(written.unmeasured, {});
});

test('run exits 1 for a measured file that is no longer on disk (G2)', () => {
  const { io, out } = setup({ 'src/a.rs': HALF_ENTRY }, { 'src/a.rs': HALF }, { disk: [] });
  assert.equal(run([], io, ROOT), 1);
  assert.match(out.stderr, /src\/a\.rs: measured but no longer on disk/);
});

test('run exits 2 when a source file is newer than the report (G3)', () => {
  const { io, out } = setup({ 'src/a.rs': HALF_ENTRY }, { 'src/a.rs': HALF }, { newer: ['src/a.rs'] });
  assert.equal(run([], io, ROOT), 2);
  assert.match(out.stderr, /the report is older than 1 source file\(s\) \(first: src\/a\.rs\); re-measure with scripts\/coverage\.sh/);
});

test('run exits 1 and names file and line for a coverage-exclusion annotation (G4)', () => {
  const { io, out } = setup({ 'src/a.rs': HALF_ENTRY }, { 'src/a.rs': HALF }, { sourceText: { 'src/a.rs': 'fn f() {}\n#[coverage(off)]\nfn g() {}' } });
  assert.equal(run([], io, ROOT), 1);
  assert.match(out.stderr, /src\/a\.rs: line 2: #\[coverage\(off\)\] \(coverage-exclusion annotations are forbidden\)/);
});

test('run --update refuses on an exclusion annotation and on a measured file missing from disk', () => {
  const ann = setup({ 'src/a.rs': HALF_ENTRY }, { 'src/a.rs': HALF }, { sourceText: { 'src/a.rs': '#![coverage(off)]' } });
  assert.equal(run(['--update'], ann.io, ROOT), 1);
  assert.deepEqual(ann.out.written, {});
  const gone = setup({ 'src/a.rs': HALF_ENTRY }, { 'src/a.rs': HALF }, { disk: [] });
  assert.equal(run(['--update'], gone.io, ROOT), 1);
  assert.match(gone.out.stderr, /no longer on disk/);
  assert.deepEqual(gone.out.written, {});
});

test('run exits 2, not a stack trace, when the sources cannot be listed or read (G5)', () => {
  const { io, out } = setup({ 'src/a.rs': HALF_ENTRY }, { 'src/a.rs': HALF }, { listError: 'EACCES: permission denied' });
  assert.equal(run([], io, ROOT), 2);
  assert.match(out.stderr, /cannot read the sources under .*EACCES/);
});

test('run exits 2 when the same file appears twice in the report (G5)', () => {
  const dup = doc({ 'src/a.rs': HALF });
  dup.data[0].files.push(dup.data[0].files[0]);
  const { io, out } = setup({ 'src/a.rs': HALF_ENTRY }, { 'src/a.rs': HALF }, { rawReport: JSON.stringify(dup) });
  assert.equal(run([], io, ROOT), 2);
  assert.match(out.stderr, /report lists src\/a\.rs more than once/);
});

test('run does not accept a prototype property name as a flag (G5)', () => {
  const { io, out } = setup({}, {});
  assert.equal(run(['constructor', 'x'], io, ROOT), 2);
  assert.match(out.stderr, /unknown argument: constructor/);
  assert.equal(run(['toString'], io, ROOT), 2);
});

test('run handles files named __proto__ and constructor in the baseline and the report (G5)', () => {
  const files = { ['__proto__']: HALF_ENTRY, constructor: FULL_ENTRY };
  const rawBaseline = `{"files":${JSON.stringify(files).replace('"__proto__"', '"__proto__"')},"unmeasured":{}}`;
  const { io, out } = setup({}, { ['__proto__']: HALF, constructor: FULL }, { rawBaseline, disk: ['__proto__', 'constructor'] });
  assert.equal(run([], io, ROOT), 0);
  assert.match(out.stdout, /coverage ratchet OK \(2 files measured/);
});

test('run honours --report, --baseline and --root', () => {
  const { io, out, fsMap } = setup({}, { 'src/a.rs': FULL });
  fsMap['/x/r.json'] = JSON.stringify(doc({ 'src/a.rs': FULL }));
  fsMap['/x/b.json'] = JSON.stringify(baselineOf({ 'src/a.rs': FULL_ENTRY }));
  assert.equal(run(['--report', '/x/r.json', '--baseline', '/x/b.json', '--root', ROOT], io, '/elsewhere'), 0);
  assert.match(out.stdout, /src\/a\.rs/);
});

// ---------- the CLI as a process ----------

function cli(args, opts = {}) {
  return spawnSync(process.execPath, [opts.script ?? CLI, ...args], { encoding: 'utf8' });
}

test('the CLI as a process: real file I/O, a real source walk, and every exit code (F5: also through a symlink)', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'covcheck-'));
  try {
    fs.mkdirSync(path.join(dir, 'src'));
    fs.writeFileSync(path.join(dir, 'src/a.rs'), '');
    fs.writeFileSync(path.join(dir, 'build.rs'), '');
    const report = path.join(dir, 'report.json');
    const baseline = path.join(dir, 'baseline.json');
    const summary = doc({ x: HALF }).data[0].files[0].summary;
    fs.writeFileSync(report, JSON.stringify({ data: [{ files: [{ filename: path.join(dir, 'src/a.rs'), summary }] }] }));
    const args = ['--report', report, '--baseline', baseline, '--root', dir];

    assert.equal(cli(args).status, 2); // baseline missing

    fs.writeFileSync(baseline, JSON.stringify(baselineOf({}, { 'build.rs': 'build script, not compiled into the test build' })));
    assert.equal(cli(args).status, 1); // src/a.rs not in the baseline
    const updated = cli([...args, '--update']);
    assert.equal(updated.status, 0);
    assert.deepEqual(JSON.parse(fs.readFileSync(baseline, 'utf8')).files['src/a.rs'], HALF_ENTRY);
    const ok = cli(args);
    assert.equal(ok.status, 0);
    assert.match(ok.stdout, /coverage ratchet OK/);

    fs.writeFileSync(path.join(dir, 'src/b.rs'), ''); // a new, unmeasured file appears on disk
    const stale = cli(args); // newer than the report: refused until re-measured (G3)
    assert.equal(stale.status, 2);
    assert.match(stale.stderr, /the report is older than 1 source file\(s\) \(first: src\/b\.rs\)/);
    const future = new Date(Date.now() + 60000);
    fs.utimesSync(report, future, future); // pretend the report was re-measured after the edit
    const missing = cli(args);
    assert.equal(missing.status, 1);
    assert.match(missing.stderr, /src\/b\.rs: on disk but neither measured nor listed/);
    fs.rmSync(path.join(dir, 'src/b.rs'));

    const link = path.join(dir, 'link.mjs'); // symlinked invocation must still check (and still fail)
    fs.symlinkSync(CLI, link);
    const viaLink = spawnSync(process.execPath, [link, '--bogus'], { encoding: 'utf8' });
    assert.equal(viaLink.status, 2);
    assert.match(viaLink.stderr, /unknown argument/);
    const linkOk = spawnSync(process.execPath, [link, ...args], { encoding: 'utf8' });
    assert.equal(linkOk.status, 0);
    assert.match(linkOk.stdout, /coverage ratchet OK/);

    const b = JSON.parse(fs.readFileSync(baseline, 'utf8'));
    b.files['src/a.rs'].lines.percent = 60;
    fs.writeFileSync(baseline, JSON.stringify(b));
    const bad = cli(args);
    assert.equal(bad.status, 1);
    assert.match(bad.stderr, /below its floor/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
