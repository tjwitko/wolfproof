// Loaders that build whatever object the data names, in each form that does and each that does not:
// every form is a line of its own, and one scan reads them all.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import path from "path";

import { sastScan } from "./sast.mjs";
import { setting } from "../lib/settings.mjs";

const haveSemgrep = spawnSync("semgrep", ["--version"], { env: { ...process.env, SEMGREP_ENABLE_VERSION_CHECK: "0" } }).status === 0;
const required = setting(process.env, "REQUIRE_SCANNERS") === "1";

const calls = (names) =>
  names.flatMap((l) => ["load", "load_all"].flatMap((f) => [`yaml.${f}(request.data, ${l})`, `yaml.${f}(request.data, Loader=${l})`, `yaml.${f}(stream=request.data, Loader=${l})`]));
const PYTHON = {
  head: "import yaml\nfrom yaml import Loader, SafeLoader as Quiet, UnsafeLoader as Loud\nfrom flask import request\n\ndef build(x):\n    return yaml.load(x, Loader=yaml.Loader)\n\ndef h():",
  blocks: [
    ...calls(["yaml.Loader", "yaml.UnsafeLoader", "yaml.CLoader", "yaml.CUnsafeLoader", "Loader", "Loud"]),
    "yaml.load(request.data)",
    "yaml.unsafe_load(request.data)",
    "yaml.unsafe_load_all(request.data)",
    "build(request.data)",
  ],
  quiet: [...calls(["yaml.SafeLoader", "yaml.CSafeLoader", "yaml.BaseLoader", "yaml.FullLoader", "Quiet"]), "yaml.safe_load(request.data)", "yaml.safe_load_all(request.data)"],
};

const sources = ["params[:s]", "request.params[:s]", "request.query_parameters[:s]", "request.request_parameters[:s]", 'request.headers["S"]', "request.body", "request.raw_post", "cookies[:s]"];
const RUBY = {
  head: "class StatesController < ApplicationController\n  def show",
  blocks: [
    ...["Marshal.load", "Marshal.restore", "YAML.load", "YAML.unsafe_load"].flatMap((f) => [`${f}(params[:s])`, `::${f}(params[:s])`, `${f}(Base64.decode64(params[:s]))`]),
    ...sources.map((s) => `Marshal.load(${s})`),
    "YAML.unsafe_load(params[:s], symbolize_names: true)",
  ],
  quiet: ["YAML.safe_load(params[:s])", "YAML.safe_load(params[:s], permitted_classes: [Date], aliases: true)", "JSON.parse(params[:s])", "Marshal.dump(params[:s])", 'Marshal.load(File.binread("s"))'],
};

const none = ["false", "[]"].flatMap((v) => [`'allowed_classes' => ${v}`, `'allowed_classes' => ${v}, 'max_depth' => 9`, `'max_depth' => 9, 'allowed_classes' => ${v}`]);
const load = (options) => `unserialize($_COOKIE['s'], ${options});`;
const PHP = {
  head: "<?php",
  blocks: [
    "unserialize($_COOKIE['s']);",
    ...["true", "[Cart::class]", "$classes"].map((v) => load(`['allowed_classes' => ${v}]`)),
    load("['max_depth' => 9]"),
    load("$options"),
    load("['allowed_classes' => false, ...$options]"),
    load("['allowed_classes' => false, 'allowed_classes' => true]"),
    load("[]"),
  ],
  quiet: [...none.flatMap((o) => [load(`[${o}]`), load(`array(${o})`), load(`options: [${o}]`)]), load('["allowed_classes" => FALSE]'), "json_decode($_COOKIE['s']);"],
};

test("a loader that builds any object blocks on request data in every form, and one that builds none stays quiet", { skip: !haveSemgrep && !required && "semgrep not installed" }, () => {
  assert.ok(haveSemgrep, "WOLFPROOF_REQUIRE_SCANNERS is set and semgrep is not on PATH");
  const dir = mkdtempSync(path.join(tmpdir(), "sast-loaders-"));
  try {
    const want = {};
    for (const [file, { head, blocks, quiet }, tail] of [["a.py", PYTHON, ""], ["a.rb", RUBY, "\n  end\nend"], ["a.php", PHP, ""]]) {
      const start = head.split("\n").length;
      [...blocks, ...quiet].forEach((l, i) => (want[`${file}:${start + i + 1} ${l}`] = i < blocks.length));
      writeFileSync(path.join(dir, file), `${head}\n${[...blocks, ...quiet].map((l) => (file === "a.php" ? l : `    ${l}`)).join("\n")}${tail}\n`);
    }
    const r = sastScan(dir);
    assert.equal(r.couldNotRun, undefined);
    assert.deepEqual(r.unparsed, []);
    const blocked = new Set(r.findings.filter((f) => f.blocking && f.category === "code injection").map((f) => f.at));
    assert.deepEqual(Object.fromEntries(Object.keys(want).map((k) => [k, blocked.has(k.split(" ")[0])])), want);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
