#!/usr/bin/env node
// node corpus/compare-records.mjs <outside.json> <inside.json> [--expected=<file> --key=<name>]
//
// Compares two records written by `corpus/run.mjs --record`, and fails on any difference not listed in
// the expected file under <name>, or listed and not seen. Exit 0 when they agree, 1 when they do not, 3
// when a fixture is in one record and not the other, or a record cannot be read, 2 on a usage error.
import { readFileSync } from "fs";

import { compareRecords } from "../lib/corpus-records.mjs";

const args = process.argv.slice(2);
const files = args.filter((a) => !a.startsWith("--"));
const value = (name) => args.find((a) => a.startsWith(`--${name}=`))?.slice(name.length + 3);
const unknown = args.filter((a) => a.startsWith("--") && !/^--(expected|key)=./.test(a));
if (files.length !== 2 || unknown.length || (value("expected") === undefined) !== (value("key") === undefined)) {
  console.error("usage: node corpus/compare-records.mjs <outside.json> <inside.json> [--expected=<file> --key=<name>]");
  process.exit(2);
}
let a, b, expected = {};
try {
  [a, b] = files.map((f) => JSON.parse(readFileSync(f, "utf8")));
  if (value("expected")) {
    const all = JSON.parse(readFileSync(value("expected"), "utf8"));
    if (!all[value("key")]) throw new Error(`${value("expected")} has no ${JSON.stringify(value("key"))}`);
    expected = all[value("key")].fixtures || {};
  }
} catch (e) {
  console.error(`compare-records: ${e.message}`);
  process.exit(3);
}
const { unexpected, stale, missing } = compareRecords(a, b, expected);
for (const m of missing) console.log(`MISSING   ${m} is in one record and not the other`);
for (const u of unexpected) console.log(`DIFFERS   ${u}`);
for (const s of stale) console.log(`NOT SEEN  ${s}  (listed as expected, and the records agree on it)`);
const n = Object.keys(a.fixtures).length;
if (missing.length) process.exit(3);
if (unexpected.length || stale.length) {
  console.log(`\n${unexpected.length} difference(s) not expected, ${stale.length} expected and not seen, over ${n} fixtures.`);
  process.exit(1);
}
console.log(`the two records agree on all ${n} fixtures, apart from the ${Object.values(expected).flat().length} expected difference(s).`);
