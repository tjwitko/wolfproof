// What one corpus run gave for each fixture, and how two runs differ: the comparison behind the CI job
// that shows `wolfproof sandbox` gives the gate's verdicts.
//
// A record keeps a fixture's exit code, its finding counts by ID, and its could-not-run lines, with the
// fixture's scratch path written as <fixture>, and what the network said to a connection that failed as
// <no connection>: it names the machine's own DNS server. So is the provider terraform init could not
// fetch, as <one of them>: of several, the one it fails on first differs from run to run. Advisories are left out: they carry timings ("passed in
// 41s") that differ between any two runs.

/** The record of one fixture's run: `r` the gate's JSON document, `counts` its findings by ID. */
export function recordOf(r, counts, work) {
  const plain = (s) => String(s).split(work).join("<fixture>")
    .replace(/\bdial (?:tcp|udp)\b.*$/gm, "<no connection>")
    .replace(/(terraform init could not fetch provider )\S+( from )/g, "$1<one of them>$2");
  // Read from the gate's report, not written: no could-not-run line starts here.
  const notRun = [...(r.couldNotRun || [])].map(plain).sort();
  return {
    exitCode: r.exitCode ?? null,
    counts: Object.fromEntries(Object.entries(counts).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))),
    couldNotRun: notRun,
  };
}

/** How fixture `b` differs from fixture `a`, one line each, in a fixed order. */
export function differences(a, b) {
  const out = [];
  if (a.exitCode !== b.exitCode) out.push(`exit ${a.exitCode} -> ${b.exitCode}`);
  for (const id of [...new Set([...Object.keys(a.counts), ...Object.keys(b.counts)])].sort()) {
    const [x, y] = [a.counts[id] || 0, b.counts[id] || 0];
    if (x !== y) out.push(`finding ${id} ${x} -> ${y}`);
  }
  const [was, now] = [new Set(a.couldNotRun), new Set(b.couldNotRun)];
  for (const l of a.couldNotRun) if (!now.has(l)) out.push(`could not run - ${l}`);
  for (const l of b.couldNotRun) if (!was.has(l)) out.push(`could not run + ${l}`);
  return out;
}

/**
 * Two records compared against the differences expected between them, `expected` mapping a fixture's
 * name to its list of difference lines. Returns what differed and was not expected, what was expected
 * and did not differ (a list that has gone stale hides the next real difference behind it), and the
 * fixtures one record has and the other does not.
 */
export function compareRecords(a, b, expected = {}) {
  const unexpected = [];
  const stale = [];
  const missing = [];
  const names = [...new Set([...Object.keys(a.fixtures), ...Object.keys(b.fixtures)])].sort();
  for (const name of names) {
    if (!a.fixtures[name] || !b.fixtures[name]) {
      missing.push(name);
      continue;
    }
    const got = differences(a.fixtures[name], b.fixtures[name]);
    const want = expected[name] || [];
    for (const d of got) if (!want.includes(d)) unexpected.push(`${name}: ${d}`);
    for (const d of want) if (!got.includes(d)) stale.push(`${name}: ${d}`);
  }
  for (const name of Object.keys(expected)) if (!names.includes(name)) stale.push(`${name}: no such fixture`);
  return { unexpected, stale, missing };
}
