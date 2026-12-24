// Through the CLI: a project whose only manifests are .NET's. It was "not applicable:
// check_dependencies — no dependency manifest was found", exit 0, and its NuGet references were never
// checked: Newtonsoft.Json 12.0.3, with a high CVE fixed in 13.0.1, passed.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync, realpathSync } from "fs";
import { tmpdir } from "os";
import path from "path";
import { spawnSync } from "child_process";
import { fileURLToPath } from "url";

const CLI = fileURLToPath(new URL("./validate.mjs", import.meta.url));

function gate(files, nodeArgs = []) {
  const dir = realpathSync(mkdtempSync(path.join(tmpdir(), "nuget-cli-")));
  const git = (...a) => spawnSync("git", ["-C", dir, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", ...a], { encoding: "utf8" });
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      writeFileSync(path.join(dir, rel), text);
    }
    git("init", "-q", "-b", "main");
    git("add", "-A");
    git("commit", "-qm", "x");
    const r = spawnSync(process.execPath, [...nodeArgs, CLI, dir, "--json"], { encoding: "utf8", timeout: 300_000, maxBuffer: 1 << 26 });
    let doc = null;
    try {
      doc = JSON.parse(r.stdout);
    } catch {
      /* the assertions say what came instead */
    }
    const deps = (xs) => (xs || []).map((x) => (typeof x === "string" ? x : x.message)).filter((m) => m.startsWith("check_dependencies"));
    return { code: r.status, out: `${r.stdout}${r.stderr}`.slice(0, 800), ran: doc?.validatorsRun || [], couldNotRun: deps(doc?.couldNotRun), findings: deps(doc?.findings), advisories: deps(doc?.advisories), notApplicable: (doc?.notApplicable || []).map((n) => n.tool) };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const proj = (refs, sdk = "Microsoft.NET.Sdk.Web") => `<Project Sdk="${sdk}">\n  <PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>\n  <ItemGroup>\n${refs}\n  </ItemGroup>\n</Project>\n`;
const API = proj('    <PackageReference Include="Newtonsoft.Json" Version="12.0.3" />\n    <PackageReference Include="AWSSDK.S3" Version="3.7.400" />');
const CVE = /^check_dependencies: NuGet\/Newtonsoft\.Json@12\.0\.3 in Api\/Api\.csproj: 1 advisory — GHSA-5crp-9r3c-p9vr \(CVSS 7\.5\)[^\n]* Fixed in 13\.0\.1; raise it to that version or later\.\n1 finding\(s\) at or above high severity in NuGet packages, in 1 package\(s\)/m;

test("a .csproj's NuGet references are checked, and a high CVE at the version written blocks, through the CLI", () => {
  const r = gate({ "Api/Api.csproj": API });
  assert.equal(r.code, 1, r.out);
  assert.ok(!r.notApplicable.includes("check_dependencies"), r.out);
  assert.match(r.findings.join("\n"), CVE);
  assert.match(r.advisories.join("\n"), /^check_dependencies: 1 \.NET project file\(s\) have no packages\.lock\.json, so their NuGet references were checked at the versions NuGet restores and their transitive packages not at all — Api\/Api\.csproj\./m);
  // An .fsproj, a .vbproj and a packages.config are read the same way.
  for (const [file, text] of [["Api/Api.fsproj", API], ["Api/Api.vbproj", API], ["Api/packages.config", '<?xml version="1.0"?>\n<packages>\n  <package id="Newtonsoft.Json" version="12.0.3" targetFramework="net48" />\n</packages>\n']]) {
    const x = gate({ [file]: text });
    assert.match(x.findings.join("\n"), new RegExp(`Newtonsoft\\.Json@12\\.0\\.3 in ${file.replace(/[./]/g, "\\$&")}: 1 advisory — GHSA-5crp-9r3c-p9vr`), file);
  }
});

test("central package management is read, a floating version with no lockfile blocks, and a lockfile covers it, through the CLI", () => {
  const cpm = gate({ "Directory.Packages.props": '<Project><ItemGroup><PackageVersion Include="Newtonsoft.Json" Version="12.0.3" /></ItemGroup></Project>\n', "Api/Api.csproj": proj('    <PackageReference Include="Newtonsoft.Json" />') });
  assert.match(cpm.findings.join("\n"), /Newtonsoft\.Json@12\.0\.3 in Api\/Api\.csproj: 1 advisory — GHSA-5crp-9r3c-p9vr/, cpm.out);
  const floating = gate({ "Api/Api.csproj": proj('    <PackageReference Include="Newtonsoft.Json" Version="13.*" />\n    <PackageReference Include="AWSSDK.S3" Version="[,3.8)" />') });
  assert.equal(floating.code, 1, floating.out);
  assert.match(floating.findings.join("\n"), /^check_dependencies: 1 \.NET manifest\(s\) reference a floating version and have no packages\.lock\.json that holds it as the project asks, so what restores is the newest version on the day, and it was not checked:\n {2}- Api\/Api\.csproj: Newtonsoft\.Json 13\.\*, AWSSDK\.S3 \[,3\.8\)\n/m);
  const lock = '{"version":1,"dependencies":{"net8.0":{"Newtonsoft.Json":{"type":"Direct","requested":"[13.*, )","resolved":"13.0.3","contentHash":"x"},"System.Text.RegularExpressions":{"type":"Transitive","resolved":"4.3.0","contentHash":"y"}}}}\n';
  const locked = gate({ "Api/Api.csproj": proj('    <PackageReference Include="Newtonsoft.Json" Version="13.*" />'), "Api/packages.lock.json": lock });
  assert.ok(!locked.findings.some((f) => /floating/.test(f)), locked.findings.join("\n"));
  // The lockfile is scanned as it is, transitive packages included.
  assert.match(locked.findings.join("\n"), /System\.Text\.RegularExpressions@4\.3\.0 in Api\/packages\.lock\.json: \d+ advisor(y|ies) — [^\n]*GHSA-cmhx-cq75-c4mj/, locked.out);
  const unread = gate({ "Api/Api.csproj": proj('    <PackageReference Include="Newtonsoft.Json" Version="$(JsonVersion)" />') });
  assert.match(unread.findings.join("\n"), /^check_dependencies: 1 \.NET manifest\(s\) reference NuGet packages by a name or at a version this check could not read, so they were not checked:\n {2}- Api\/Api\.csproj: Newtonsoft\.Json \$\(JsonVersion\): a property this does not resolve/m, unread.out);
});

test("references a file projects share holds are checked, and the transitive packages they bring in are named as not checked, through the CLI", () => {
  const shared = (x) => `<Project>\n  <ItemGroup>\n    ${x}\n  </ItemGroup>\n</Project>\n`;
  const fixed = '<PackageReference Include="Newtonsoft.Json" Version="13.0.3" />';
  const lock = '{"version":1,"dependencies":{"net8.0":{"Newtonsoft.Json":{"type":"Direct","requested":"[13.0.3, )","resolved":"13.0.3","contentHash":"x"}}}}\n';
  const esc = (file) => file.replace(/[./]/g, "\\$&");
  const named = (file) => new RegExp(`^check_dependencies: 1 \\.NET project file\\(s\\) have no packages\\.lock\\.json, .* their transitive packages not at all — ${esc(file)}\\.`, "m");
  for (const [file, text] of [["Directory.Build.props", fixed], ["Directory.Build.targets", fixed], ["build/common.props", fixed], ["Directory.Packages.props", fixed.replace("PackageReference", "GlobalPackageReference")]]) {
    const bad = gate({ "Api/Api.csproj": proj(""), [file]: shared(text.replace("13.0.3", "12.0.3")) });
    assert.match(bad.findings.join("\n"), new RegExp(`Newtonsoft\\.Json@12\\.0\\.3 in ${esc(file)}: 1 advisory — GHSA-5crp-9r3c-p9vr`), `${file} ${bad.out}`);
    const good = gate({ "Api/Api.csproj": proj(""), [file]: shared(text) });
    assert.deepEqual([good.code, good.findings], [0, []], `${file} ${good.out}`);
    assert.match(good.advisories.join("\n"), named(file), file);
    // With a lockfile that holds it, there is nothing unchecked to name.
    const locked = gate({ "Api/Api.csproj": proj(""), [file]: shared(text), "Api/packages.lock.json": lock });
    assert.deepEqual([locked.code, locked.findings, locked.advisories], [0, [], []], `${file} ${locked.out}`);
  }
});

test("Paket's files, and a project file that does not parse, are named and block, through the CLI", () => {
  const paket = gate({ "paket.dependencies": "nuget Newtonsoft.Json 12.0.3\n", "paket.lock": "NUGET\n    Newtonsoft.Json (12.0.3)\n" });
  assert.equal(paket.code, 1, paket.out);
  assert.match(paket.findings.join("\n"), /- paket\.dependencies: it is Paket's, which this check does not read\n {2}- paket\.lock: /);
  const broken = gate({ "Api/Api.csproj": API.replace("</Project>", "") });
  assert.equal(broken.code, 1, broken.out);
  assert.match(broken.findings.join("\n"), /- Api\/Api\.csproj: its <project> is not closed/);
});

test("what a project's other packages report does not count NuGet's, through the CLI", () => {
  const lock = JSON.stringify({ name: "a", version: "1.0.0", lockfileVersion: 3, packages: { "": { name: "a", version: "1.0.0", dependencies: { lodash: "4.17.4" } }, "node_modules/lodash": { version: "4.17.4", resolved: "https://registry.npmjs.org/lodash/-/lodash-4.17.4.tgz", integrity: "sha512-x" } } });
  const r = gate({ "package.json": '{"name":"a","version":"1.0.0","dependencies":{"lodash":"4.17.4"}}\n', "package-lock.json": lock, "Api/Api.csproj": API });
  // Any form of the count: lodash@4.17.4 has advisories with no severity score as well as high ones.
  const other = r.findings.find((f) => /^check_dependencies: npm\/lodash@4\.17\.4/.test(f));
  assert.ok(other, r.findings.join("\n"));
  assert.doesNotMatch(other, /NuGet|Newtonsoft|"counts"|unclassifiedFindings|packagesWithFindings/);
  // Its total counts lodash's advisories, and not NuGet's.
  const n = Number(other.match(/: (\d+) advisor/)[1]);
  assert.match(other, new RegExp(`\\n${n} finding\\(s\\)[^\\n]*, in 1 package\\(s\\)`));
  assert.match(r.findings.join("\n"), CVE);
});

// dep-audit's NuGet findings were left out whenever the NuGet scan ran, in files it does not read too.
const PKG = { "package.json": '{"name":"a","version":"1.0.0"}\n', "package-lock.json": JSON.stringify({ name: "a", version: "1.0.0", lockfileVersion: 3, packages: { "": { name: "a", version: "1.0.0" } } }) };
const LOCK = (v) => JSON.stringify({ version: 1, dependencies: { "net8.0": { "Newtonsoft.Json": { type: "Direct", requested: `[${v}, )`, resolved: v, contentHash: "x" } } } });
const DEPS = (v) =>
  JSON.stringify({
    runtimeTarget: { name: ".NETCoreApp,Version=v8.0" },
    targets: { ".NETCoreApp,Version=v8.0": { "A/1.0.0": { dependencies: { "Newtonsoft.Json": v }, runtime: { "A.dll": {} } }, [`Newtonsoft.Json/${v}`]: { runtime: { "lib/netstandard2.0/Newtonsoft.Json.dll": {} } } } },
    libraries: { "A/1.0.0": { type: "project", serviceable: false, sha512: "" }, [`Newtonsoft.Json/${v}`]: { type: "package", serviceable: true, sha512: "x" } },
  });
const BOM = (v) => JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.5", version: 1, components: [{ type: "library", name: "Newtonsoft.Json", version: v, purl: `pkg:nuget/Newtonsoft.Json@${v}` }] });
const ONCE = /GHSA-5crp-9r3c-p9vr/g;

for (const [file, text] of [
  ["Api/packages.lock.json", LOCK],
  ["dist/packages.lock.json", LOCK],
  ["bin/packages.lock.json", LOCK],
  ["venv/packages.lock.json", LOCK],
  ["obj/packages.lock.json", LOCK],
  ["Api/A.deps.json", DEPS],
  ["bom.json", BOM],
  ["a.cdx.json", BOM],
]) {
  test(`a vulnerable NuGet package in ${file} blocks, once, and a fixed one does not, through the CLI`, () => {
    const bad = gate({ ...PKG, [file]: text("12.0.3") });
    assert.equal(bad.code, 1, bad.out);
    assert.equal(bad.findings.filter((f) => /Newtonsoft\.Json/.test(f)).length, 1, bad.findings.join("\n"));
    assert.equal(bad.findings.join("\n").match(ONCE)?.length, 1, bad.findings.join("\n"));
    const good = gate({ ...PKG, [file]: text("13.0.3") });
    assert.deepEqual([good.code, good.findings], [0, []], good.out);
    // Beside a project that references the same package at another version, each is its own.
    const beside = gate({ ...PKG, [file]: text("12.0.3"), "Web/Web.csproj": proj('    <PackageReference Include="Newtonsoft.Json" Version="13.0.3" />') });
    assert.equal(beside.code, 1, beside.out);
    assert.match(beside.findings.join("\n"), /Newtonsoft\.Json/, beside.out);
  });
}

test("a project in a build's output directory is checked, and one git ignores is not applicable, through the CLI", () => {
  for (const dir of ["bin", "dist", "obj"]) {
    const bad = gate({ [`${dir}/Api.csproj`]: API });
    assert.equal(bad.code, 1, bad.out);
    assert.match(bad.findings.join("\n"), new RegExp(`Newtonsoft\\.Json@12\\.0\\.3 in ${dir}/Api\\.csproj`));
    const good = gate({ [`${dir}/Api.csproj`]: API.replace("12.0.3", "13.0.3") });
    assert.deepEqual([good.code, good.findings, good.notApplicable.includes("check_dependencies")], [0, [], false], good.out);
    const ignored = gate({ ".gitignore": `${dir}/\n`, [`${dir}/Api.csproj`]: API });
    assert.deepEqual([ignored.code, ignored.findings, ignored.notApplicable.includes("check_dependencies")], [0, [], true], ignored.out);
  }
});

test("a lockfile that is not the project's, or not as it asks, does not cover, and one under another name is scanned, through the CLI", () => {
  const p = (v, props = "") => `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework>${props}</PropertyGroup><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="${v}" /></ItemGroup></Project>\n`;
  const stale = gate({ "Api/Api.csproj": p("12.0.3"), "Api/packages.lock.json": LOCK("13.0.3") });
  assert.equal(stale.code, 1, stale.out);
  assert.match(stale.findings.join("\n"), /Newtonsoft\.Json@12\.0\.3 in Api\/Api\.csproj/);
  const right = gate({ "Api/Api.csproj": p("13.0.3"), "Api/packages.lock.json": LOCK("13.0.3") });
  assert.deepEqual([right.code, right.findings], [0, []], right.out);
  for (const [lock, props] of [["Api/packages.Api.lock.json", ""], ["locks/api.json", "<NuGetLockFilePath>../locks/api.json</NuGetLockFilePath>"]]) {
    const bad = gate({ "Api/Api.csproj": p("12.0.3", props), [lock]: LOCK("12.0.3") });
    assert.equal(bad.code, 1, bad.out);
    assert.match(bad.findings.join("\n"), new RegExp(`Newtonsoft\\.Json@12\\.0\\.3 in ${lock.replaceAll(".", "\\.")}: 1 advisory — GHSA-5crp`), bad.out);
    const good = gate({ "Api/Api.csproj": p("13.0.3", props), [lock]: LOCK("13.0.3") });
    assert.deepEqual([good.code, good.findings], [0, []], good.out);
  }
});

// What restores 12.0.3, or the newest on the day, in ways the first version of this check did not see. Each
// with the fixed version in its place is clean.
const PROJ = (body, props = "") => `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework>${props}</PropertyGroup>${body}</Project>\n`;
const ITEMS = (x) => `<ItemGroup>${x}</ItemGroup>`;
const JSON_AT = (v) => `<PackageReference Include="Newtonsoft.Json" Version="${v}" />`;
const FILE = (x) => `<Project>${x}</Project>\n`;
const PROPS = (x) => `<PropertyGroup>${x}</PropertyGroup>`;
const SERILOG = '<PackageReference Include="Serilog" Version="4.2.0" />';
const LOCK_AT = (requested, resolved, more = {}) => JSON.stringify({ version: 1, dependencies: { "net8.0": { "Newtonsoft.Json": { type: "Direct", requested, resolved, contentHash: "x" }, ...more } } });
const SERILOG_LOCKED = { Serilog: { type: "Direct", requested: "[4.2.0, )", resolved: "4.2.0", contentHash: "x" } };
const CVE_AT = /Newtonsoft\.Json@12\.0\.3 in [^\n]*GHSA-5crp-9r3c-p9vr/;

for (const [name, want, bad, good] of [
  ["a stale lockfile's fixed version", CVE_AT, { "A.csproj": PROJ(ITEMS(JSON_AT("12.0.3") + SERILOG)), "packages.lock.json": LOCK_AT("[12.0.3, )", "13.0.3") }, { "A.csproj": PROJ(ITEMS(JSON_AT("13.0.3") + SERILOG)), "packages.lock.json": LOCK_AT("[13.0.3, )", "13.0.3", SERILOG_LOCKED) }],
  ["a stale lockfile's floating version", /reference a floating version .*\n {2}- A\.csproj: Newtonsoft\.Json 12\.\*/, { "A.csproj": PROJ(ITEMS(JSON_AT("12.*") + SERILOG)), "packages.lock.json": LOCK_AT("[12.*, )", "13.0.3") }, { "A.csproj": PROJ(ITEMS(JSON_AT("12.*") + SERILOG)), "packages.lock.json": LOCK_AT("[12.*, )", "13.0.3", SERILOG_LOCKED) }],
  ["a lockfile that resolved another version than the one asked for", CVE_AT, { "A.csproj": PROJ(ITEMS(JSON_AT("12.0.3"))), "packages.lock.json": LOCK_AT("[12.0.3, )", "13.0.3") }, { "A.csproj": PROJ(ITEMS(JSON_AT("13.0.3"))), "packages.lock.json": LOCK_AT("[13.0.3, )", "13.0.3") }],
  ...[
    ["an import by a function", (v) => ({ "A.csproj": PROJ("<Import Project=\"$([System.IO.Path]::Combine('$(MSBuildProjectDirectory)','x.y'))\" />"), "x.y": FILE(ITEMS(JSON_AT(v))) })],
    ["a Remove by a property of two values", (v) => ({ "A.csproj": PROJ(ITEMS(`${JSON_AT(v)}<PackageReference Remove="$(X)" />`), '<X>Serilog</X><X Condition="\'$(CI_X)\' == \'1\'">Newtonsoft.Json</X>') })],
    ["a project in .nuget/", (v) => ({ ".nuget/A.csproj": PROJ(ITEMS(JSON_AT(v))) })],
    ["a default read through another property", (v) => ({ "A.csproj": PROJ(ITEMS(JSON_AT("$(W)")), "<V>13.0.3</V>"), "Directory.Build.props": FILE(PROPS(`<V Condition="'$(V)' == ''">${v}</V><W>$(V)</W>`)) })],
    ["an override that may be empty", (v) => ({ "A.csproj": PROJ(ITEMS('<PackageReference Include="Newtonsoft.Json" VersionOverride="$(X)" />'), '<X Condition="\'$(CI_X)\' == \'1\'">13.0.3</X>'), "Directory.Packages.props": FILE(PROPS("<ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>") + ITEMS(`<PackageVersion Include="Newtonsoft.Json" Version="${v}" />`)) })],
    ["a property that names a file the SDK imports", (v) => ({ "A.csproj": PROJ(ITEMS(JSON_AT("13.0.3")), "<AfterMicrosoftNETSdkTargets>$(MSBuildProjectDirectory)/x.targets</AfterMicrosoftNETSdkTargets>"), "x.targets": FILE(ITEMS(`<PackageReference Update="Newtonsoft.Json" Version="${v}" />`)) })],
    ["metadata without an Update, in a target", (v) => ({ "A.csproj": PROJ(`${ITEMS(JSON_AT("13.0.3"))}<Target Name="T" BeforeTargets="CollectPackageReferences">${ITEMS(`<PackageReference><Version>${v}</Version></PackageReference>`)}</Target>`) })],
  ].map(([n, files]) => [n, CVE_AT, files("12.0.3"), files("13.0.3")]),
  ["a package a target's task adds", /A\.csproj: a target's task adds a PackageReference, which this does not read/, { "A.csproj": PROJ('<Target Name="T" BeforeTargets="CollectPackageReferences"><CreateItem Include="Newtonsoft.Json" AdditionalMetadata="Version=12.0.3"><Output TaskParameter="Include" ItemName="PackageReference" /></CreateItem></Target>') }, { "A.csproj": PROJ(`${ITEMS(JSON_AT("13.0.3"))}<Target Name="T"><CreateItem Include="a.cs"><Output TaskParameter="Include" ItemName="Compile" /></CreateItem></Target>`) }],
  ["a property of a response file", /Directory\.Build\.rsp: it sets V for every project under it/, { "A.csproj": PROJ(ITEMS(JSON_AT("$(V)")), "<V>13.0.3</V>"), "Directory.Build.rsp": "-p:V=12.0.3\n" }, { "A.csproj": PROJ(ITEMS(JSON_AT("$(V)")), "<V>13.0.3</V>"), "Directory.Build.rsp": "-nologo -p:UseSharedCompilation=false\n" }],
  ["a project reference that is not in the lockfile", /A\.csproj: Newtonsoft\.Json 12\.\*/, { "A.csproj": PROJ(ITEMS(JSON_AT("12.*") + '<ProjectReference Include="b/B.csproj" />')), "b/B.csproj": PROJ(""), "packages.lock.json": LOCK_AT("[12.*, )", "13.0.3") }, { "A.csproj": PROJ(ITEMS(JSON_AT("12.*") + '<ProjectReference Include="b/B.csproj" />')), "b/B.csproj": PROJ(""), "packages.lock.json": LOCK_AT("[12.*, )", "13.0.3", { b: { type: "Project" } }) }],
  ["an import by a function of a file that is there", CVE_AT, { "A.csproj": PROJ(ITEMS(JSON_AT("13.0.3")) + "<Import Project=\"$([MSBuild]::NormalizePath('$(MSBuildThisFileDirectory)', 'local.y'))\" Condition=\"Exists('local.y')\" />"), "local.y": FILE(ITEMS('<PackageReference Update="Newtonsoft.Json" Version="12.0.3" />')) }, { "A.csproj": PROJ(ITEMS(JSON_AT("13.0.3")) + "<Import Project=\"$([MSBuild]::NormalizePath('$(MSBuildThisFileDirectory)', 'local.y'))\" Condition=\"Exists('local.y')\" />") }],
]) {
  test(`${name} blocks, and the fixed one does not, through the CLI`, () => {
    const a = gate(bad);
    assert.equal(a.code, 1, a.out);
    assert.match(a.findings.join("\n"), want);
    const b = gate(good);
    assert.deepEqual([b.code, b.findings, b.notApplicable.includes("check_dependencies")], [0, [], false], b.out);
  });
}

test("a NuGet scan that fails is a check that could not run, and the other checks run, through the CLI", () => {
  const dir = realpathSync(mkdtempSync(path.join(tmpdir(), "nuget-throws-")));
  try {
    // \`fn\` of fs, called from agent/nuget.mjs on a path that matches \`when\`, does \`then\`.
    const preload = (name, fn, when, then) => {
      const f = path.join(dir, `${name}.mjs`);
      writeFileSync(f, `import fs from "fs";\nimport { syncBuiltinESMExports } from "module";\nconst real = fs.${fn};\nfs.${fn} = (p, ...a) => (${when}.test(String(p)) && /agent.nuget\\.mjs/.test(new Error().stack) ? (${then})() : real(p, ...a));\nsyncBuiltinESMExports();\n`);
      return f;
    };
    const full = '() => { throw new Error("ENOSPC: no space left\\non device"); }';
    for (const [name, args, said] of [
      // A full disk, where the scan makes its scratch directory, and where it writes there.
      ["mkdtemp", ["mkdtempSync", "/wolfproof-nuget-/", full], /^check_dependencies: the NuGet references could not be checked — could not make a temporary directory under \S+ \(ENOSPC: no space left on device\)\.$/m],
      ["write", ["writeFileSync", "/packages\\.config$/", full], /^check_dependencies: the NuGet references could not be checked — could not write a file in a temporary directory under \S+ \(ENOSPC: no space left on device\)\.$/m],
      // The walk that looks for manifests, given what it cannot use.
      ["walk", ["readdirSync", "/nuget-cli-[^/]*$/", "() => null"], /^check_dependencies: the \.NET manifests could not be looked for, so none was checked — .*\.$/m],
    ]) {
      const r = gate({ "Api/Api.csproj": API }, ["--import", preload(name, ...args)]);
      assert.equal(r.code, 3, `${name}: ${r.out}`);
      assert.match(r.couldNotRun.join("\n"), said, `${name}: ${r.out}`);
      assert.ok(r.ran.includes("check_auth_posture") && r.ran.includes("scan_path"), `${name}: ${r.out}`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
