import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync } from "fs";
import { tmpdir } from "os";
import path from "path";

import { nugetVersion, nugetReferences, nugetFiles, parseXml } from "./nuget.mjs";

function inDir(files, fn) {
  const dir = mkdtempSync(path.join(tmpdir(), "nuget-"));
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    writeFileSync(path.join(dir, rel), text);
  }
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const proj = (refs, extra = "") => `<Project Sdk="Microsoft.NET.Sdk">\n  <PropertyGroup><TargetFramework>net8.0</TargetFramework>${extra}</PropertyGroup>\n  <ItemGroup>\n${refs}\n  </ItemGroup>\n</Project>\n`;

test("the version NuGet restores for a version as written", () => {
  for (const [v, want] of [
    ["12.0.3", { version: "12.0.3" }],
    ["3.7.400", { version: "3.7.400" }],
    ["[12.0.3]", { version: "12.0.3" }],
    ["[12.0.3, )", { version: "12.0.3" }],
    ["[1.0,2.0)", { version: "1.0" }],
    ["1.0.0-beta.2", { version: "1.0.0-beta.2" }],
    ["12.*", { floating: "12.*" }],
    ["*", { floating: "*" }],
    ["1.2.*-*", { floating: "1.2.*-*" }],
    ["[,3.8)", { floating: "[,3.8)" }],
    ["(,2.0]", { floating: "(,2.0]" }],
    ["(1.0,)", { unread: "an exclusive lower bound ((1.0,))" }],
    ["", { unread: "no version" }],
  ]) assert.deepEqual(nugetVersion(v), want, v);
});

test("references from project files, packages.config, central package management and properties", () => {
  const files = {
    "Api/Api.csproj": proj('    <PackageReference Include="Newtonsoft.Json" Version="12.0.3" />\n    <PackageReference Include="Serilog">\n      <Version>2.10.0</Version>\n    </PackageReference>\n    <PackageReference Include="AWSSDK.S3" Version="$(AwsVersion)" />\n    <PackageReference Include="Polly" Version="7.*" />\n    <!-- <PackageReference Include="Old" Version="1.0.0" /> -->'),
    "Directory.Build.props": "<Project><PropertyGroup><AwsVersion>3.7.400</AwsVersion></PropertyGroup></Project>\n",
    "Cpm/Directory.Packages.props": '<Project><ItemGroup><PackageVersion Include="Newtonsoft.Json" Version="12.0.3" /><PackageVersion Include="Dapper" Version="2.0.0" /></ItemGroup></Project>\n',
    "Cpm/Web/Web.csproj": proj('    <PackageReference Include="Newtonsoft.Json" />\n    <PackageReference Include="Dapper" VersionOverride="2.1.0" />\n    <PackageReference Include="Unknown.Pkg" />\n    <PackageReference Include="Lib" Version="$(NotSet)" />'),
    "Legacy/packages.config": '<?xml version="1.0"?>\n<packages>\n  <package id="log4net" version="2.0.8" targetFramework="net48" />\n</packages>\n',
    "Locked/Locked.fsproj": proj('    <PackageReference Include="FSharp.Core" Version="6.*" />'),
    "Locked/packages.lock.json": '{"version":1,"dependencies":{"net8.0":{}}}\n',
    "Api/obj/project.assets.json": "{}",
  };
  inDir(files, (dir) => {
    assert.deepEqual(nugetFiles(dir), { projects: ["Api/Api.csproj", "Cpm/Web/Web.csproj", "Locked/Locked.fsproj"], packagesConfig: ["Legacy/packages.config"], central: ["Cpm/Directory.Packages.props"], buildProps: ["Directory.Build.props"], msbuild: [], locks: ["Locked/packages.lock.json"], paket: [] });
    const [api, web, locked, legacy] = nugetReferences(dir);
    assert.deepEqual(api.refs.map((r) => `${r.name}@${r.version}`), ["Newtonsoft.Json@12.0.3", "Serilog@2.10.0", "AWSSDK.S3@3.7.400"]);
    assert.deepEqual(api.floating, ["Polly 7.*"]);
    assert.equal(api.lock, null);
    assert.deepEqual(web.refs.map((r) => `${r.name}@${r.version}`), ["Newtonsoft.Json@12.0.3", "Dapper@2.1.0"]);
    assert.deepEqual(web.unread, ["Unknown.Pkg: no version, and Cpm/Directory.Packages.props names none for it", "Lib $(NotSet): a property this does not resolve"]);
    assert.equal(locked.lock, "Locked/packages.lock.json");
    assert.deepEqual(legacy.refs.map((r) => `${r.name}@${r.version}`), ["log4net@2.0.8"]);
  });
});

const P = (x) => `<Project>\n  <ItemGroup>\n    ${x}\n  </ItemGroup>\n</Project>\n`;
const REF = '<PackageReference Include="Newtonsoft.Json" Version="12.0.3" />';
const seen = (files) => inDir(files, (dir) => nugetReferences(dir).flatMap((e) => e.refs.filter((x) => !x.covered).map((x) => `${e.manifest}: ${x.name}@${x.version}`)));
const problems = (files) => inDir(files, (dir) => nugetReferences(dir).flatMap((e) => [...e.floating, ...e.unread, ...(e.error ? [`${e.manifest}: ${e.error}`] : [])]));

test("every form a reference is written in is read", () => {
  for (const x of [
    "<PackageReference Include='Newtonsoft.Json' Version='12.0.3' />",
    '<PackageReference\n  Include = "Newtonsoft.Json"\n  Version = "12.0.3"\n/>',
    '<PackageReference Include="Newtonsoft&#46;Json" Version="12.0.3" />',
    '<PackageReference Include="Newtonsoft.Json"><Version><![CDATA[12.0.3]]></Version></PackageReference>',
    '<packagereference include="Newtonsoft.Json" version="12.0.3" />',
    '<PackageReference Include="Newtonsoft.Json" Version="12.0.3" Label="a > b" />',
    '<Choose><When Condition="x"><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="12.0.3" /></ItemGroup></When></Choose>',
  ]) assert.deepEqual(seen({ "A.csproj": P(x) }), ["A.csproj: Newtonsoft.Json@12.0.3"], x);
  assert.deepEqual(seen({ "A.csproj": P('<PackageReference Include="A; B" Version="1.0.0" />') }), ["A.csproj: A@1.0.0", "A.csproj: B@1.0.0"]);
  assert.deepEqual(seen({ "A.CSPROJ": P(REF) }), ["A.CSPROJ: Newtonsoft.Json@12.0.3"]);
  assert.deepEqual(seen({ "packages.config": "<packages><package id='Newtonsoft.Json' version='12.0.3' /></packages>" }), ["packages.config: Newtonsoft.Json@12.0.3"]);
  assert.deepEqual(seen({ "A.csproj": P(`<!-- ${REF} -->`) }), []);
  // UTF-16, as Visual Studio has written them.
  inDir({ "x/keep": "" }, (dir) => {
    writeFileSync(path.join(dir, "A.csproj"), Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(P(REF), "utf16le")]));
    assert.deepEqual(nugetReferences(dir)[0].refs.map((x) => x.version), ["12.0.3"]);
  });
});

test("a reference in a file projects share is that file's", () => {
  const none = { "A.csproj": P("") };
  for (const f of ["Directory.Build.props", "Directory.Build.targets", "build/common.props", "eng/x.targets"]) assert.deepEqual(seen({ ...none, [f]: P(REF) }), [`${f}: Newtonsoft.Json@12.0.3`], f);
  assert.deepEqual(seen({ ...none, "Directory.Packages.props": P('<GlobalPackageReference Include="Newtonsoft.Json" Version="12.0.3" />') }), ["Directory.Packages.props: Newtonsoft.Json@12.0.3"]);
  assert.deepEqual(seen({ ...none, "directory.packages.props": P('<PackageVersion Include="X" Version="1.0.0" />') }), []);
  // A build's output, and a tool's packages, are not.
  for (const f of ["obj/A.csproj", "bin/A.csproj", ".nuget/packages/x/x.props"]) assert.deepEqual(seen({ ...none, [f]: P(REF) }), [], f);
});

test("a version a condition chooses is checked at each it may be", () => {
  const central = (x) => ({ "A.csproj": P('<PackageReference Include="N" />'), "Directory.Packages.props": P(x) });
  assert.deepEqual(seen(central('<PackageVersion Include="N" Version="1.0.0" Condition="a" /><PackageVersion Include="N" Version="2.0.0" Condition="b" />')), ["A.csproj: N@1.0.0", "A.csproj: N@2.0.0"]);
  assert.deepEqual(seen(central('<PackageVersion Include="N" Version="2.0.0" /><PackageVersion Update="N" Version="1.0.0" />')), ["A.csproj: N@1.0.0"]);
  const prop = (groups) => ({ "A.csproj": `<Project>${groups}<ItemGroup><PackageReference Include="N" Version="$(V)" /></ItemGroup></Project>` });
  assert.deepEqual(seen(prop('<PropertyGroup Condition="a"><V>1.0.0</V></PropertyGroup><PropertyGroup Condition="b"><V>2.0.0</V></PropertyGroup>')), ["A.csproj: N@1.0.0", "A.csproj: N@2.0.0"]);
  assert.deepEqual(seen(prop("<PropertyGroup><W>1.0.0</W><V>$(W)</V></PropertyGroup>")), ["A.csproj: N@1.0.0"]);
  assert.deepEqual(seen({ ...prop(""), "build/versions.props": "<Project><PropertyGroup><V>1.0.0</V></PropertyGroup></Project>" }), ["A.csproj: N@1.0.0"]);
  assert.deepEqual(seen({ "A.csproj": P('<PackageReference Include="N" Version="2.0.0" /><PackageReference Update="N" Version="1.0.0" />') }), ["A.csproj: N@1.0.0"]);
  assert.deepEqual(seen({ "A.csproj": P('<PackageReference Include="N" />'), "Directory.Build.targets": P('<PackageReference Update="N" Version="1.0.0" />') }), ["A.csproj: N@1.0.0"]);
  // A property that is itself, or that has no end, is not resolved.
  for (const g of ["<PropertyGroup><V>$(V)</V></PropertyGroup>", "<PropertyGroup><V>$(W)</V><W>$(V)</W></PropertyGroup>"]) assert.match(problems(prop(g)).join(), /a property this does not resolve/);
});

test("a lockfile covers what it holds, and a reference it does not is checked", () => {
  const lock = (...names) => JSON.stringify({ version: 1, dependencies: { "net8.0": Object.fromEntries(names.map((n) => [n, { type: "Direct", resolved: "1.0.0" }])) } });
  const two = P('<PackageReference Include="A" Version="1.*" /><PackageReference Include="B" Version="1.0.0" />');
  assert.deepEqual(seen({ "A.csproj": two, "packages.lock.json": lock("A", "B") }), []);
  assert.deepEqual(problems({ "A.csproj": two, "packages.lock.json": lock("A", "B") }), []);
  assert.deepEqual(seen({ "A.csproj": two, "packages.lock.json": lock("a") }), ["A.csproj: B@1.0.0"]);
  assert.match(problems({ "A.csproj": two, "packages.lock.json": lock("B") }).join(), /A 1\.\*/);
  assert.deepEqual(seen({ "A.csproj": two, "packages.lock.json": "not json" }), ["A.csproj: B@1.0.0"]);
  // A shared file's are covered where every project's lockfile holds them.
  const shared = { "Directory.Build.props": P('<PackageReference Include="A" Version="1.*" />'), "x/X.csproj": P(""), "y/Y.csproj": P(""), "x/packages.lock.json": lock("A") };
  assert.match(problems(shared).join(), /A 1\.\*/);
  assert.deepEqual(problems({ ...shared, "y/packages.lock.json": lock("A") }), []);
});

test("a file that does not parse, and Paket's, are named", () => {
  for (const [text, why] of [[`${P(REF)}<!-- `, /comment in it is not closed/], ["<Project><ItemGroup>", /is not closed/], ["<Project></ItemGroup>", /closes nothing/], ['<Project a="', /tag in it is not closed/]]) assert.match(problems({ "A.csproj": text }).join(), why, text);
  assert.match(problems({ "paket.lock": "NUGET\n" }).join(), /Paket's/);
  // One that mentions no package is not a manifest.
  assert.deepEqual(problems({ "A.csproj": P(REF), "build/x.targets": "<Project>" }), []);
});

test("an XML text that repeats or nests without end is read in no time", () => {
  for (const t of ["<!--", "<a", '<a b="', "<a>", "</a>", "<PropertyGroup><V>", "<![CDATA[", "&#1;", '<PackageReference Include="a" >']) {
    const started = Date.now();
    parseXml(t.repeat(Math.floor(500_000 / t.length)));
    assert.ok(Date.now() - started < 2000, `${t}: ${Date.now() - started} ms`);
  }
});
