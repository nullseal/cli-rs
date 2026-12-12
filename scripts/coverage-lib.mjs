// Library behind scripts/coverage-check.mjs: the per-file coverage ratchet for the Rust CLI
// workspace. No dependencies — plain Node. Every function is unit-tested to 100%
// (scripts/coverage-check.test.mjs); logic diagram + branch -> test table:
// docs/architecture/logic/coverage-check.md
import fs from 'node:fs';
import path from 'node:path';

export const METRICS = ['lines', 'functions', 'regions'];

const has = Object.hasOwn;
const newMap = () => Object.create(null);
const isObj = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);
const isCount = (v) => Number.isInteger(v) && v >= 0;

/** Round down to 2 decimals so a stored floor never exceeds the real value. */
export function floor2(x) {
  return Math.floor(x * 100 + 1e-7) / 100;
}

/** Shape-check an llvm-cov export document. Returns a list of errors (empty = well formed). */
export function validateReport(doc) {
  if (!isObj(doc) || !Array.isArray(doc.data) || doc.data.length !== 1 || !isObj(doc.data[0]) || !Array.isArray(doc.data[0].files)) {
    return ['report: expected {"data":[{"files":[...]}]} with exactly one data entry'];
  }
  const errors = [];
  doc.data[0].files.forEach((f, i) => {
    if (!isObj(f) || typeof f.filename !== 'string' || !isObj(f.summary)) {
      errors.push(`report file #${i}: needs a string filename and a summary object`);
      return;
    }
    for (const m of METRICS) {
      const s = f.summary[m];
      if (!isObj(s) || !isCount(s.count) || !isCount(s.covered) || s.covered > s.count) {
        errors.push(`${f.filename}: summary.${m} needs integers with count >= covered >= 0`);
      }
    }
  });
  return errors;
}

/** Shape-check coverage-baseline.json. Returns a list of errors (empty = well formed). */
export function validateBaseline(b) {
  if (!isObj(b) || !isObj(b.files) || !isObj(b.unmeasured)) {
    return ['baseline: expected an object with "files" and "unmeasured" objects'];
  }
  const errors = [];
  for (const k of Object.keys(b)) {
    if (k !== 'files' && k !== 'unmeasured') errors.push(`baseline: unknown top-level key "${k}"`);
  }
  for (const [file, reason] of Object.entries(b.unmeasured)) {
    if (typeof reason !== 'string' || reason.trim() === '') errors.push(`unmeasured ${file}: needs a non-empty reason string`);
    if (has(b.files, file)) errors.push(`${file}: listed both in files and in unmeasured`);
  }
  for (const [file, e] of Object.entries(b.files)) {
    if (!isObj(e) || Object.keys(e).sort().join() !== 'complete,functions,lines,regions') {
      errors.push(`${file}: entry must have exactly lines, functions, regions and complete`);
      continue;
    }
    let allZero = true;
    for (const m of METRICS) {
      const v = e[m];
      if (!isObj(v) || Object.keys(v).sort().join() !== 'missed,percent') {
        errors.push(`${file}: ${m} must have exactly percent and missed`);
        continue;
      }
      if (!(Number.isFinite(v.percent) && v.percent >= 0 && v.percent <= 100)) errors.push(`${file}: ${m}.percent must be a number from 0 to 100`);
      if (!isCount(v.missed)) errors.push(`${file}: ${m}.missed must be a non-negative integer`);
      if (v.missed !== 0) allZero = false;
    }
    if (typeof e.complete !== 'boolean') errors.push(`${file}: complete must be true or false`);
    else if (e.complete !== allZero) errors.push(`${file}: complete is ${e.complete} but the recorded missed counts say ${allZero}`);
  }
  return errors;
}

/** Well-formed report -> { relativePath: { lines|functions|regions: {count, covered, missed, percent}, } }. */
export function parseReport(doc, root) {
  const out = newMap();
  for (const f of doc.data[0].files) {
    const entry = {};
    for (const m of METRICS) {
      const { count, covered } = f.summary[m];
      entry[m] = { count, covered, missed: count - covered, percent: floor2(count === 0 ? 100 : (covered / count) * 100) };
    }
    out[path.relative(root, f.filename)] = entry;
  }
  return out;
}

/** Report paths that cannot be trusted: outside the root, or the same file twice after path normalisation. */
export function pathProblems(doc, root) {
  const seen = new Set();
  const problems = [];
  for (const f of doc.data[0].files) {
    const rel = path.relative(root, f.filename);
    if (rel.startsWith('..')) problems.push(`report file outside the root: ${rel}`);
    if (seen.has(rel)) problems.push(`report lists ${rel} more than once`);
    seen.add(rel);
  }
  return problems;
}

/** Coverage-exclusion annotations (forbidden by the coverage policy) in one source file: ["line N: text"]. */
export function findExclusions(text) {
  const re = /#!?\[\s*coverage\s*\(\s*off\b|\bcfg\s*\(\s*(?:not\s*\(\s*)?coverage(?:_nightly)?\b|\bcfg_attr\s*\(\s*coverage\b/;
  const out = [];
  text.split('\n').forEach((line, i) => {
    if (re.test(line)) out.push(`line ${i + 1}: ${line.trim()}`);
  });
  return out;
}

const fmt = (e) => METRICS.map((m) => `${m} ${e[m].percent.toFixed(2)}% (${e[m].missed} missed)`).join(', ');
const isComplete = (cur) => METRICS.every((m) => cur[m].missed === 0);

/**
 * Compare the measurement, the baseline and the files on disk. Returns lists of messages:
 *  regressions  — worse than the baseline (blocks everything)
 *  improved     — better than the baseline (stale baseline)
 *  added        — measured but not in the baseline
 *  removed      — in the baseline but not measured
 *  unlisted     — on disk, neither measured nor listed under "unmeasured"
 *  gone         — listed under "unmeasured" but no longer on disk
 *  nowMeasured  — listed under "unmeasured" but measured now
 */
export function analyze(measured, baseline, disk) {
  const r = { regressions: [], improved: [], added: [], removed: [], unlisted: [], gone: [], nowMeasured: [], missing: [] };
  const onDisk = new Set(disk);
  for (const file of Object.keys(measured).sort()) {
    if (!onDisk.has(file)) r.missing.push(file);
    if (!has(baseline.files, file)) {
      r.added.push(file);
      continue;
    }
    const base = baseline.files[file];
    const cur = measured[file];
    for (const m of METRICS) {
      const pctBad = !(cur[m].percent >= base[m].percent);
      const missedBad = !(cur[m].missed <= base[m].missed);
      if (pctBad) r.regressions.push(`${file}: ${m} ${cur[m].percent.toFixed(2)}% is below its floor ${base[m].percent.toFixed(2)}%`);
      if (missedBad) r.regressions.push(`${file}: ${m} misses ${cur[m].missed}, more than the recorded ${base[m].missed}`);
      if (!pctBad && !missedBad && (cur[m].missed < base[m].missed || cur[m].percent > base[m].percent)) {
        r.improved.push(`${file}: ${m} improved to ${cur[m].percent.toFixed(2)}% (${cur[m].missed} missed), baseline has ${base[m].percent.toFixed(2)}% (${base[m].missed} missed)`);
      }
    }
    if (base.complete && !isComplete(cur)) r.regressions.push(`${file}: marked complete but lines, functions and regions are not all 100%`);
  }
  for (const file of Object.keys(baseline.files).sort()) {
    if (!has(measured, file)) r.removed.push(file);
  }
  for (const file of disk) {
    if (!has(measured, file) && !has(baseline.unmeasured, file)) r.unlisted.push(file);
  }
  for (const file of Object.keys(baseline.unmeasured).sort()) {
    if (!onDisk.has(file)) r.gone.push(file);
    else if (has(measured, file)) r.nowMeasured.push(file);
  }
  return r;
}

/** The exact record of the measurement, as written to the baseline. */
export function entryOf(cur) {
  const e = {};
  for (const m of METRICS) e[m] = { percent: cur[m].percent, missed: cur[m].missed };
  e.complete = isComplete(cur);
  return e;
}

/** Baseline after an accepted update: every measured file recorded exactly; "unmeasured" kept for files still on disk and still unmeasured. */
export function nextBaseline(measured, baseline, disk) {
  const files = newMap();
  for (const file of Object.keys(measured).sort()) files[file] = entryOf(measured[file]);
  const unmeasured = newMap();
  for (const file of Object.keys(baseline.unmeasured).sort()) {
    if (!has(measured, file) && disk.includes(file)) unmeasured[file] = baseline.unmeasured[file];
  }
  return { files, unmeasured };
}

const pad = (s, n) => String(s).padEnd(n);
const num = (s, n) => String(s).padStart(n);

/** Per-file table: lines, missed lines, line %, function %, region %, plus a TOTAL row (percentages rounded down). */
export function formatTable(measured) {
  const files = Object.keys(measured).sort();
  const width = Math.max(4, ...files.map((f) => f.length));
  const head = `${pad('File', width)} ${num('Lines', 6)} ${num('Missed', 6)} ${num('Line%', 7)} ${num('Func%', 7)} ${num('Region%', 7)}`;
  const row = (name, c, miss, l, f, g) =>
    `${pad(name, width)} ${num(c, 6)} ${num(miss, 6)} ${num(l.toFixed(2), 7)} ${num(f.toFixed(2), 7)} ${num(g.toFixed(2), 7)}`;
  const sum = { lines: [0, 0], functions: [0, 0], regions: [0, 0] };
  const rows = files.map((f) => {
    const m = measured[f];
    for (const k of METRICS) {
      sum[k][0] += m[k].count;
      sum[k][1] += m[k].covered;
    }
    return row(f, m.lines.count, m.lines.missed, m.lines.percent, m.functions.percent, m.regions.percent);
  });
  const pct = ([c, v]) => floor2(c === 0 ? 100 : (v / c) * 100);
  const total = row('TOTAL', sum.lines[0], sum.lines[0] - sum.lines[1], pct(sum.lines), pct(sum.functions), pct(sum.regions));
  const rule = '-'.repeat(head.length);
  return [head, rule, ...rows, rule, total].join('\n');
}

/**
 * Every Rust source under root (relative paths, sorted): all *.rs files except under target/ and dot-directories.
 * A symlinked directory is refused (it would hide files or loop), as is any unreadable directory.
 */
export function listSources(root) {
  const out = [];
  const walk = (rel) => {
    for (const d of fs.readdirSync(path.join(root, rel), { withFileTypes: true })) {
      const child = rel === '' ? d.name : `${rel}/${d.name}`;
      if (d.isSymbolicLink() && fs.statSync(path.join(root, child)).isDirectory()) throw new Error(`${child} is a symlinked directory; refusing to follow it`);
      if (d.isDirectory()) {
        if (d.name !== 'target' && !d.name.startsWith('.')) walk(child);
      } else if (d.name.endsWith('.rs')) out.push(child);
    }
  };
  walk('');
  return out.sort();
}

function parseArgs(argv, root) {
  const opts = {
    update: false,
    prune: false,
    report: path.join(root, 'target/llvm-cov/coverage.json'),
    baseline: path.join(root, 'coverage-baseline.json'),
    root,
  };
  const valued = { '--report': 'report', '--baseline': 'baseline', '--root': 'root' };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--update') opts.update = true;
    else if (a === '--prune') opts.prune = true;
    else if (Object.hasOwn(valued, a)) {
      if (i + 1 >= argv.length) return { error: `${a} needs a value` };
      opts[valued[a]] = argv[++i];
    } else return { error: `unknown argument: ${a}` };
  }
  if (opts.prune && !opts.update) return { error: '--prune only makes sense with --update' };
  return opts;
}

function readJson(io, file) {
  try {
    return { value: JSON.parse(io.readFile(file)) };
  } catch (e) {
    return { error: `cannot read ${file}: ${e.message}` };
  }
}

const list = (title, items) => (items.length ? `${title} (${items.length}):\n${items.map((p) => `  - ${p}`).join('\n')}\n` : '');

/** Entry point with injectable I/O. Returns the process exit code. Never returns 0 without having checked. */
export function run(argv, io, defaultRoot) {
  const opts = parseArgs(argv, defaultRoot);
  if (opts.error) {
    io.stderr(`${opts.error}\n`);
    return 2;
  }
  const rep = readJson(io, opts.report);
  const base = readJson(io, opts.baseline);
  const fatal = [rep.error, base.error].filter(Boolean);
  if (fatal.length === 0) fatal.push(...validateReport(rep.value), ...validateBaseline(base.value));
  if (fatal.length === 0) {
    fatal.push(...pathProblems(rep.value, opts.root));
    if (rep.value.data[0].files.length === 0) fatal.push('report contains no files');
  }
  let disk = [];
  const texts = newMap();
  if (fatal.length === 0) {
    try {
      disk = io.listSources(opts.root);
      const reportTime = io.mtimeMs(opts.report);
      const newer = disk.filter((f) => io.mtimeMs(path.join(opts.root, f)) > reportTime);
      if (newer.length > 0) fatal.push(`the report is older than ${newer.length} source file(s) (first: ${newer[0]}); re-measure with scripts/coverage.sh`);
      for (const f of disk) texts[f] = io.readFile(path.join(opts.root, f));
    } catch (e) {
      fatal.push(`cannot read the sources under ${opts.root}: ${e.message}`);
    }
  }
  if (fatal.length > 0) {
    io.stderr(`${fatal.join('\n')}\n`);
    return 2;
  }
  const measured = parseReport(rep.value, opts.root);
  const baseline = base.value;
  io.stdout(`${formatTable(measured)}\n`);
  const a = analyze(measured, baseline, disk);
  const removedMsg = (f) => `${f}: in the baseline (${fmt(baseline.files[f])}) but not measured`;
  const goneMsg = (f) => `${f}: listed under "unmeasured" but no longer on disk`;
  const unlistedMsg = (f) => `${f}: on disk but neither measured nor listed under "unmeasured" in coverage-baseline.json`;
  const missingMsg = (f) => `${f}: measured but no longer on disk (the report is out of date)`;
  const excluded = disk.flatMap((f) => findExclusions(texts[f]).map((x) => `${f}: ${x} (coverage-exclusion annotations are forbidden)`));

  if (!opts.update) {
    const bad = [...a.regressions, ...excluded, ...a.missing.map(missingMsg), ...a.unlisted.map(unlistedMsg), ...a.gone.map(goneMsg), ...a.removed.map(removedMsg)];
    const stale = [
      ...a.improved,
      ...a.added.map((f) => `${f}: measured but not in the baseline`),
      ...a.nowMeasured.map((f) => `${f}: listed under "unmeasured" but now measured`),
    ];
    if (bad.length + stale.length > 0) {
      io.stderr(`coverage ratchet FAILED\n${list('violations', bad)}${list('baseline is stale — run scripts/coverage.sh --update', stale)}`);
      return 1;
    }
    io.stdout(`coverage ratchet OK (${Object.keys(measured).length} files measured, ${Object.keys(baseline.unmeasured).length} unmeasured)\n`);
    return 0;
  }

  const blocking = [...a.regressions, ...excluded, ...a.missing.map(missingMsg), ...a.unlisted.map(unlistedMsg)];
  if (blocking.length > 0) {
    io.stderr(`refusing to update: the tree violates the existing baseline; nothing written\n${list('violations', blocking)}`);
    return 1;
  }
  const drops = [...a.removed.map(removedMsg), ...a.gone.map(goneMsg)];
  if (drops.length > 0 && !opts.prune) {
    io.stderr(`refusing to drop baseline entries without --prune; nothing written\n${list('would be removed', drops)}`);
    return 1;
  }
  const next = nextBaseline(measured, baseline, disk);
  io.stdout(`${list('added', a.added.map((f) => `${f}: ${fmt(measured[f])}`))}${list('removed', drops)}${list('improved', a.improved)}`);
  io.writeFile(opts.baseline, `${JSON.stringify(next, null, 2)}\n`);
  io.stdout(`coverage-baseline.json updated (${Object.keys(next.files).length} files, ${Object.keys(next.unmeasured).length} unmeasured)\n`);
  return 0;
}
