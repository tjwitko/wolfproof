import test from "node:test";
import assert from "node:assert/strict";
import fsModule, { mkdtempSync, writeFileSync, mkdirSync, rmSync, symlinkSync, readFileSync, readdirSync } from "fs";
import { syncBuiltinESMExports } from "module";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import path from "path";

import { nugetVersion, nugetReferences, nugetFiles, hasNugetManifest, packageKey, parseXml, scanNuget } from "./nuget.mjs";

function inDir(files, fn) {
  const dir = mkdtempSync(path.join(tmpdir(), "nuget-"));
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    if (typeof text === "object") symlinkSync(text.link, path.join(dir, rel));
    else writeFileSync(path.join(dir, rel), text);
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
  };
  inDir(files, (dir) => {
    const { all, ...listed } = nugetFiles(dir);
    assert.deepEqual(all, Object.keys(files).sort());
    assert.deepEqual(listed, { projects: ["Api/Api.csproj", "Cpm/Web/Web.csproj", "Locked/Locked.fsproj"], packagesConfig: ["Legacy/packages.config"], central: ["Cpm/Directory.Packages.props"], buildProps: ["Directory.Build.props"], msbuild: [], locks: ["Locked/packages.lock.json"], paket: [], outside: [] });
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
    '</ItemGroup><Choose><When Condition="x"><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="12.0.3" /></ItemGroup></When></Choose><ItemGroup>',
    '<PackageReference Include="Newtonsoft&#000000046;Json" Version="12.0.3" />',
    '<PackageReference Include="Newtonsoft%2EJson" Version="12%2E0.3" />',
    '<PackageReference Include="Newtonsoft.Json" Version="012.0.3.0+abc" />',
    '<PackageReference Include="Newtonsoft.Json"><Version>\n 12.0.3\n</Version></PackageReference>',
    `<?a > <!-- ?><PackageReference Include="Newtonsoft.Json" Version="12.0.3" /><?b --> ?>`,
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
  assert.deepEqual(seen({ ...none, "Directory.Packages.props": P(REF) }), ["Directory.Packages.props: Newtonsoft.Json@12.0.3"]);
});

test("a version a condition chooses is checked at each it may be", () => {
  const central = (x) => ({ "A.csproj": P('<PackageReference Include="N" />'), "Directory.Packages.props": P(x) });
  assert.deepEqual(seen(central('<PackageVersion Include="N" Version="1.0.0" Condition="a" /><PackageVersion Include="N" Version="2.0.0" Condition="b" />')), ["A.csproj: N@1.0.0", "A.csproj: N@2.0.0"]);
  assert.deepEqual(seen(central('<PackageVersion Include="N" Version="2.0.0" /><PackageVersion Update="N" Version="1.0.0" />')), ["A.csproj: N@2.0.0", "A.csproj: N@1.0.0"]);
  const prop = (groups) => ({ "A.csproj": `<Project>${groups}<ItemGroup><PackageReference Include="N" Version="$(V)" /></ItemGroup></Project>` });
  assert.deepEqual(seen(prop('<PropertyGroup Condition="a"><V>1.0.0</V></PropertyGroup><PropertyGroup Condition="b"><V>2.0.0</V></PropertyGroup>')), ["A.csproj: N@1.0.0", "A.csproj: N@2.0.0"]);
  assert.deepEqual(seen(prop("<PropertyGroup><W>1.0.0</W><V>$(W)</V></PropertyGroup>")), ["A.csproj: N@1.0.0"]);
  assert.deepEqual(seen({ ...prop(""), "build/versions.props": "<Project><PropertyGroup><V>1.0.0</V></PropertyGroup></Project>" }), ["A.csproj: N@1.0.0"]);
  assert.deepEqual(seen({ "A.csproj": P('<PackageReference Include="N" Version="2.0.0" /><PackageReference Update="N" Version="1.0.0" />') }), ["A.csproj: N@2.0.0", "A.csproj: N@1.0.0"]);
  assert.deepEqual(seen({ "A.csproj": P('<PackageReference Include="N" />'), "Directory.Build.targets": P('<PackageReference Update="N" Version="1.0.0" />') }), ["A.csproj: N@1.0.0"]);
  // A property that is itself, or that has no end, is not resolved.
  for (const g of ["<PropertyGroup><V>$(V)</V></PropertyGroup>", "<PropertyGroup><V>$(W)</V><W>$(V)</W></PropertyGroup>"]) assert.match(problems(prop(g)).join(), /a property this does not resolve/);
});

test("a lockfile covers what it holds, and a reference it does not is checked", () => {
  const ASKED = { a: "[1.*, )", b: "[1.0.0, )" };
  const lock = (...names) => JSON.stringify({ version: 1, dependencies: { "net8.0": Object.fromEntries(names.map((n) => [n, { type: "Direct", requested: ASKED[n.toLowerCase()], resolved: "1.0.0" }])) } });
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

const V = (v) => `<PackageReference Include="Newtonsoft.Json" Version="${v}" />`;
const OLD = /Newtonsoft\.Json@12\.0\.3$/m;
/** Whether 12.0.3 is checked, or something is named as not read: either blocks. */
const stops = (files) => OLD.test(seen(files).join("\n")) || problems(files).length > 0;
const project = (body) => `<Project>${body}</Project>`;
const PG = (x) => `<PropertyGroup>${x}</PropertyGroup>`;
const IG = (x) => `<ItemGroup>${x}</ItemGroup>`;
const CENTRAL = { "Directory.Packages.props": P('<PackageVersion Include="Newtonsoft.Json" Version="13.0.3" />') };
const NOVERSION = '<PackageReference Include="Newtonsoft.Json" />';

test("a name that comes to plain text is read under it, and one that does not is named", () => {
  const old = "A.csproj: Newtonsoft.Json@12.0.3";
  for (const [name, set] of [["$(Pk)", "<Pk>Newtonsoft.Json</Pk>"], ["$(Pk).Json", "<Pk>Newtonsoft</Pk>"], ["$(Pk)", "<Pk>Newtonsoft%2EJson</Pk>"], ["$(Pk)", "<Pk>Newtonsoft.Json;</Pk>"]]) {
    assert.deepEqual(seen({ "A.csproj": project(PG(set) + IG(`<PackageReference Include="${name}" Version="12.0.3" />`)) }), [old], name);
  }
  for (const name of ["$(Pk)", "@(Deps)", "@(PackageVersion)", "Newton*", "a b", "&x;", "$([System.String]::Copy('a'))"]) assert.match(problems({ "A.csproj": P(`<PackageReference Include="${name}" Version="13.0.3" />`) }).join(), /a name this does not resolve/, name);
  assert.deepEqual(problems({ "A.csproj": P('<PackageReference Include="A_b-c.D9; É.x" Version="1.0.0" />') }), []);
});

test("a version more than one place in reach sets is checked at each", () => {
  // Each restores 12.0.3 (dotnet restore 10.0.402); the same with 13.0.3 for it does not stop.
  for (const [name, files] of [
    ["two Version children", (v) => ({ "A.csproj": P(`<PackageReference Include="Newtonsoft.Json"><Version>13.0.3</Version><Version>${v}</Version></PackageReference>`) })],
    ["two with conditions", (v) => ({ "A.csproj": P(`<PackageReference Include="Newtonsoft.Json"><Version Condition="a">13.0.3</Version><Version Condition="b">${v}</Version></PackageReference>`) })],
    ["Update in an imported .targets", (v) => ({ "A.csproj": project(IG(V("13.0.3")) + '<Import Project="eng/x.targets" />'), "eng/x.targets": P(`<PackageReference Update="Newtonsoft.Json" Version="${v}" />`) })],
    ["Update of all", (v) => ({ "A.csproj": P(V("13.0.3")), "Directory.Build.targets": P(`<PackageReference Update="@(PackageReference)" Version="${v}" />`) })],
    ["Update by a wildcard", (v) => ({ "A.csproj": P(V("13.0.3")), "Directory.Build.targets": P(`<PackageReference Update="Newton*" Version="${v}" />`) })],
    ["VersionOverride by Update", (v) => ({ ...CENTRAL, "A.csproj": P(NOVERSION), "Directory.Build.targets": P(`<PackageReference Update="Newtonsoft.Json" VersionOverride="${v}" />`) })],
    ["PackageVersion Update in the project", (v) => ({ ...CENTRAL, "A.csproj": P(`${NOVERSION}<PackageVersion Update="Newtonsoft.Json" Version="${v}" />`) })],
    ["PackageVersion Update in Directory.Build.targets", (v) => ({ ...CENTRAL, "A.csproj": P(NOVERSION), "Directory.Build.targets": P(`<PackageVersion Update="Newtonsoft.Json" Version="${v}" />`) })],
    ["PackageVersion twice", (v) => ({ "A.csproj": P(NOVERSION), "Directory.Packages.props": P(`<PackageVersion Include="Newtonsoft.Json" Version="${v}" /><PackageVersion Include="Newtonsoft.Json" Version="13.0.3" />`) })],
    ["an ItemDefinitionGroup's", (v) => ({ "A.csproj": project(`<ItemDefinitionGroup><PackageReference><Version>${v}</Version></PackageReference></ItemDefinitionGroup>${IG(NOVERSION)}`) })],
    ["property in Directory.Build.targets", (v) => ({ "A.csproj": project(PG("<V>13.0.3</V>") + IG(V("$(V)"))), "Directory.Build.targets": project(PG(`<V>${v}</V>`)) })],
    ["property in an import", (v) => ({ "A.csproj": project(`${PG("<V>13.0.3</V>")}<Import Project="v.props" />${IG(V("$(V)"))}`), "v.props": project(PG(`<V>${v}</V>`)) })],
    ["property in an import of Directory.Build.props", (v) => ({ "A.csproj": P(V("$(V)")), "Directory.Build.props": project(`${PG("<V>13.0.3</V>")}<Import Project="eng/v.props" />`), "eng/v.props": project(PG(`<V>${v}</V>`)) })],
    ["property that another has taken by then", (v) => ({ "A.csproj": project(PG(`<V>${v}</V><W>$(V)</W><V>13.0.3</V>`) + IG(V("$(W)"))) })],
    ["property a target sets", (v) => ({ "A.csproj": project(PG(`<V>${v}</V>`) + IG(V("$(V)")) + `<Target Name="T">${PG("<V>13.0.3</V>")}</Target>`) })],
  ]) {
    assert.equal(OLD.test(seen(files("12.0.3")).join("\n")), true, name);
    assert.deepEqual([seen(files("13.0.3")).length, stops(files("13.0.3"))], [1, false], name);
  }
});

test("of two Includes of a name the first is taken, as NuGet takes it, and a Remove takes it back", () => {
  assert.deepEqual(seen({ "A.csproj": P(V("12.0.3") + V("13.0.3")) }), ["A.csproj: Newtonsoft.Json@12.0.3"]);
  assert.deepEqual(seen({ "A.csproj": P(V("13.0.3") + V("12.0.3")) }), ["A.csproj: Newtonsoft.Json@13.0.3"]);
  // One a condition may leave out is not the first for certain.
  assert.deepEqual(seen({ "A.csproj": P(V('13.0.3" Condition="a') + V("12.0.3")) }), ["A.csproj: Newtonsoft.Json@13.0.3", "A.csproj: Newtonsoft.Json@12.0.3"]);
  const removed = (remove) => ({ "A.csproj": project(IG(V("12.0.3")) + remove + IG(V("13.0.3"))) });
  assert.deepEqual(seen(removed(IG('<PackageReference Remove="Newtonsoft.Json" />'))), ["A.csproj: Newtonsoft.Json@13.0.3"]);
  for (const x of [IG('<PackageReference Remove="Newtonsoft.Json" Condition="a" />'), IG('<PackageReference Remove="$(Nope)" />'), `<Target Name="T">${IG('<PackageReference Remove="Newtonsoft.Json" />')}</Target>`]) assert.deepEqual(seen(removed(x)), ["A.csproj: Newtonsoft.Json@12.0.3"], x);
});

test("a property's default is left out only where an unconditional value is set", () => {
  const p = (props, more = {}) => ({ "A.csproj": project(PG(props) + IG(V("$(V)"))), ...more });
  const DEFAULT = `<V Condition="'$(V)' == ''">12.0.3</V>`;
  assert.deepEqual(seen(p(`<V>13.0.3</V>${DEFAULT}`)), ["A.csproj: Newtonsoft.Json@13.0.3"]);
  assert.deepEqual(seen(p(DEFAULT, { "Directory.Build.props": project(PG("<V>13.0.3</V>")) })), ["A.csproj: Newtonsoft.Json@13.0.3"]);
  assert.deepEqual(seen({ "A.csproj": project(`${PG("<V>13.0.3</V>")}<PropertyGroup Condition="$(V)==''"><V>12.0.3</V></PropertyGroup>${IG(V("$(V)"))}`) }), ["A.csproj: Newtonsoft.Json@13.0.3"]);
  for (const x of [DEFAULT, `<V></V>${DEFAULT}`, `<V Condition="a">13.0.3</V>${DEFAULT}`, `<V>13.0.3</V><V Condition="'$(W)' == ''">12.0.3</V>`, `<V>$(Nope)</V>${DEFAULT}`]) assert.equal(OLD.test(seen(p(x)).join("\n")), true, x);
  // Set in a file the project does not import, or may not.
  assert.equal(OLD.test(seen({ ...p(DEFAULT), "x/v.props": project(PG("<V>13.0.3</V>")) }).join("\n")), true);
  assert.equal(OLD.test(seen(p(`<ImportDirectoryBuildProps>false</ImportDirectoryBuildProps>${DEFAULT}`, { "Directory.Build.props": project(PG("<V>13.0.3</V>")) })).join("\n")), true);
  assert.equal(OLD.test(seen({ "A.csproj": project(`<Import Project="v.props" Condition="a" />${PG(DEFAULT)}${IG(V("$(V)"))}`), "v.props": project(PG("<V>13.0.3</V>")) }).join("\n")), true);
});

test("what a project imports is read, whatever it is named and wherever it is", () => {
  const imp = (project_, file, more = {}) => (v) => ({ "s/A.csproj": project(`<Import Project="${project_}" />`), [file]: P(V(v)), ...more });
  for (const [name, files] of [
    [".xml", imp("deps.xml", "s/deps.xml")],
    [".proj", imp("deps.proj", "s/deps.proj")],
    ["bin/", imp("bin/deps.props", "s/bin/deps.props")],
    ["dist/", imp("..\\dist\\deps.props", "dist/deps.props")],
    ["node_modules/", imp("node_modules/deps.txt", "s/node_modules/deps.txt")],
    ["another case", imp("ENG/Deps.XML", "s/eng/deps.xml")],
    ["an escape", imp("deps%2Exml", "s/deps.xml")],
    ["two", imp("no.xml;deps.xml", "s/deps.xml")],
    ["a wildcard", imp("eng/*.xml", "s/eng/deps.xml")],
    ["this file's directory", imp("$(MSBuildThisFileDirectory)eng/deps.xml", "s/eng/deps.xml")],
    ["the project's directory", imp("$(MSBuildProjectDirectory)/eng/deps.xml", "s/eng/deps.xml")],
    ["a property", imp("$(E)/deps.xml", "eng/deps.xml", { "Directory.Build.props": project(PG("<E>$(MSBuildThisFileDirectory)eng</E>")) })],
    ["a property nothing sets", imp("$(SolutionDir)eng/deps.xml", "eng/deps.xml")],
    ["a file above", imp("$([MSBuild]::GetPathOfFileAbove('deps.xml', '$(MSBuildThisFileDirectory)../'))", "deps.xml")],
    ["through another", imp("a.xml", "s/b.xml", { "s/a.xml": project('<Import Project="b.xml" />') })],
    ["DirectoryBuildPropsPath", (v) => ({ "A.csproj": project(PG("<DirectoryBuildPropsPath>$(MSBuildProjectDirectory)/eng/x.txt</DirectoryBuildPropsPath>")), "eng/x.txt": P(V(v)) })],
    ["CustomAfterMicrosoftCommonTargets", (v) => ({ "A.csproj": P(""), "Directory.Build.props": project(PG("<CustomAfterMicrosoftCommonTargets>$(MSBuildThisFileDirectory)eng/x.txt</CustomAfterMicrosoftCommonTargets>")), "eng/x.txt": P(V(v)) })],
    [".user", (v) => ({ "A.csproj": P(""), "A.csproj.user": P(V(v)) })],
    ["a link", (v) => ({ "real/x.txt": P(V(v)), "A.csproj": { link: "real/x.txt" } })],
    ["bin/ project", (v) => ({ "bin/A.csproj": P(V(v)) })],
    ["dist/ project", (v) => ({ "dist/A.csproj": P(V(v)) })],
    ["obj/ project", (v) => ({ "obj/A.csproj": P(V(v)) })],
  ]) {
    assert.equal(OLD.test(seen(files("12.0.3")).join("\n")), true, name);
    assert.deepEqual([seen(files("13.0.3")).length, stops(files("13.0.3"))], [1, false], name);
  }
  // The SDK's own, one that is not there, and one a condition never takes.
  for (const x of ['<Import Project="Sdk.props" Sdk="Microsoft.NET.Sdk" />', '<Import Project="$(VSToolsPath)\\x.targets" />', '<Import Project="gone.props" />', '<Import Project="eng/d.xml" Condition="false" />']) assert.deepEqual([seen({ "A.csproj": project(x), "eng/d.xml": P(REF) }), problems({ "A.csproj": project(x), "eng/d.xml": P(REF) })], [[], []], x);
  // Out of the project, where there is one.
  inDir({ "x.props": P(REF), "p/A.csproj": project('<Import Project="../x.props" />'), "p/B.csproj": { link: "../x.props" } }, (dir) => {
    const text = nugetReferences(path.join(dir, "p")).flatMap((e) => [...e.unread, ...(e.error ? [`${e.manifest}: ${e.error}`] : [])]);
    assert.deepEqual(text, ["it imports ../x.props, which is outside the project", "B.csproj: it is a link out of the project, which this check does not follow"]);
  });
});

test("a directory for a build's output is left out where git ignores it, and then there is no manifest", () => {
  inDir({ "bin/A.csproj": P(REF) }, (dir) => {
    assert.equal(hasNugetManifest(nugetFiles(dir)), true);
    spawnSync("git", ["-C", dir, "init", "-q"]);
    writeFileSync(path.join(dir, ".gitignore"), "bin/\n");
    assert.deepEqual([hasNugetManifest(nugetFiles(dir)), nugetReferences(dir)], [false, []]);
  });
});

test("a lockfile covers a reference only where what it requested is what the project asks for", () => {
  const lock = (requested, fw = "net8.0", more = {}) => JSON.stringify({ version: 1, dependencies: { [fw]: { "Newtonsoft.Json": { type: "Direct", requested, resolved: /^\[12\.0\.3/.test(requested ?? "") ? "12.0.3" : "13.0.3", ...more } } } });
  const at = (v, l, props = "<TargetFramework>net8.0</TargetFramework>") => ({ "A.csproj": project(PG(props) + IG(V(v))), "packages.lock.json": l });
  for (const [v, requested] of [["12.0.3", "[13.0.3, )"], ["13.*", "[13.0.3, )"], ["[12.0.3]", "[12.0.3, )"], ["*", "[13.*, )"], ["[,14)", "(, 15.0.0)"], ["12.0.3", undefined]]) assert.equal(stops(at(v, lock(requested))), true, `${v} ${requested}`);
  for (const [v, requested] of [["12.0.3", "[12.0.3, )"], ["13.*", "[13.*, )"], ["[12.0.3]", "[12.0.3, 12.0.3]"], ["*", "[*, )"], ["(,14)", "(, 14.0.0)"], ["12.0.3.0", "[12.0.3, )"], ["[12.0,13)", "[12.0.0, 13.0.0)"], ["1.0.0-*", "[1.0.0-*, )"]]) assert.deepEqual([seen(at(v, lock(requested))), problems(at(v, lock(requested)))], [[], []], `${v} ${requested}`);
  // What the project does not ask for itself, and a section of a framework it does not build for.
  assert.equal(stops(at("13.*", lock("[13.*, )", "net8.0", { type: "Transitive" }))), true);
  assert.equal(stops(at("13.*", lock("[13.*, )", "net5.0"))), true);
  assert.equal(stops(at("13.*", lock("[13.*, )"), "<TargetFrameworks>net8.0;net9.0</TargetFrameworks>")), true);
  for (const [tfm, section] of [["net8.0-windows", "net8.0-windows7.0"], ["netstandard2.0", ".NETStandard,Version=v2.0"], ["net472", ".NETFramework,Version=v4.7.2"], ["$(Later)", "net8.0"]]) assert.equal(stops(at("13.*", lock("[13.*, )", section), `<TargetFramework>${tfm}</TargetFramework>`)), false, tfm);
  // A version only the SDK knows is the lockfile's; one a project's own files make is not.
  assert.equal(stops(at("$(BundledVersion)", lock("[13.0.3, )"))), false);
  assert.equal(stops(at("$([System.String]::Copy('12.0.3'))", lock("[13.0.3, )"))), true);
});

test("the lockfile is the one NuGet reads: a large one, one for the project's name, one a property names", () => {
  const dep = { type: "Direct", requested: "[13.*, )", resolved: "13.0.3" };
  const lock = (d) => JSON.stringify({ version: 1, dependencies: { "net8.0": d } });
  const floats = P(V("13.*"));
  const many = Object.fromEntries(Array.from({ length: 9000 }, (_, i) => [`Pkg.Number.${i}`, { type: "Transitive", resolved: "1.0.0", contentHash: "abcdefghijklmnopqrstuvwxyzabcdefghijklmnop" }]));
  assert.ok(lock(many).length > 600_000);
  assert.deepEqual(problems({ "A.csproj": floats, "packages.lock.json": lock({ ...many, "Newtonsoft.Json": dep }) }), []);
  assert.deepEqual(problems({ "A b.csproj": floats, "packages.A_b.lock.json": lock({ "Newtonsoft.Json": dep }) }), []);
  const named = (p) => ({ "A.csproj": project(PG(`<NuGetLockFilePath>${p}</NuGetLockFilePath>`) + IG(V("13.*"))), "locks/a.json": lock({ "Newtonsoft.Json": dep }), "packages.lock.json": lock({}) });
  for (const p of ["locks/a.json", "locks\\a.json", "$(MSBuildThisFileDirectory)locks/a.json"]) assert.deepEqual(problems(named(p)), [], p);
  // Another project's, one that is not there, and one this cannot tell.
  assert.equal(stops({ "A.csproj": floats, "packages.B.lock.json": lock({ "Newtonsoft.Json": dep }) }), true);
  for (const p of ["locks/b.json", "$(Nope)", "../a.json"]) assert.equal(stops(named(p)), true, p);
  // The project's own before the directory's.
  assert.equal(stops({ "A.csproj": floats, "packages.A.lock.json": lock({}), "packages.lock.json": lock({ "Newtonsoft.Json": dep }) }), true);
  assert.match(problems({ "A.csproj": P(""), "packages.A.lock.json": "not json" }).join(), /packages\.A\.lock\.json: it is not a lockfile this check can read/);
});

test("what a condition never takes is not read, and an override without central management is", () => {
  assert.deepEqual(problems({ "A.csproj": P('<PackageReference Include="X" Version="1.*" Condition="False" />') }), []);
  assert.match(problems({ "A.csproj": P('<PackageReference Include="X" Version="1.*" Condition="\'$(F)\' == \'false\'" />') }).join(), /X 1\.\*/);
  assert.deepEqual(seen({ "A.csproj": P(V('12.0.3" VersionOverride="13.0.3')) }), ["A.csproj: Newtonsoft.Json@13.0.3"]);
  assert.match(problems({ "A.csproj": `<!DOCTYPE Project [ <!ENTITY x "> <!-- "> ]>${P(REF)}<!-- -->` }).join(), /DOCTYPE/);
});

test("a package is the same however its version is written", () => {
  for (const [a, b] of [["12.0.3", "12.0.3.0"], ["1.0", "1.0.0"], ["1.0.0-Beta", "1.0.0-beta"], ["12.0.3", "012.0.3+x"]]) assert.equal(packageKey("A", a), packageKey("a", b));
  for (const [a, b] of [["12.0.3", "12.0.3.1"], ["1.0", "1.0.1"], ["1.0.0", "1.0.0-beta"]]) assert.notEqual(packageKey("A", a), packageKey("A", b));
});

test("inputs made to take long do not", () => {
  const twenty = (l) => Array.from({ length: 20 }, (_, i) => `<PropertyGroup Condition="c"><P${l}>$(P${l + 1})${i}</P${l}></PropertyGroup>`).join("");
  const levels = (k) => project(Array.from({ length: k }, (_, l) => twenty(l)).join("") + PG(`<P${k}>1</P${k}>`) + IG(V("$(P0)")));
  const doubling = project(PG(Array.from({ length: 60 }, (_, i) => `<P${i}>$(P${i + 1})$(P${i + 1})</P${i}>`).join("") + "<P60>1</P60>") + IG(V("$(P0)")));
  const cycle = project(PG(Array.from({ length: 60 }, (_, i) => `<P${i}>${Array.from({ length: 60 }, (_, j) => `$(P${j})`).join("")}</P${i}>`).join("")) + IG(V("$(P0)")));
  const names = Array.from({ length: 4000 }, (_, i) => i);
  for (const [name, files, want] of [
    ["spaces in a range", { "A.csproj": P(V(`[${" ".repeat(250_000)}x`)) }, /does not read/],
    ["spaces before a bracket", { "A.csproj": P(V(`[1${" ".repeat(250_000)}1`)) }, /does not read/],
    ["a long word in a tag", { "A.csproj": P(`<PackageReference ${"x".repeat(250_000)} Include="N" Version="1.*" />`) }, /N 1\.\*/],
    ["a long import", { "A.csproj": project(`<Import Project="$([MSBuild]::GetPathOfFileAbove(${" ".repeat(250_000)}" />${IG(V("1.*"))}`) }, /1\.\*/],
    ["stars in an import", { "A.csproj": project(`<Import Project="${"*a".repeat(100_000)}" />${IG(V("1.*"))}`), [`${"a".repeat(200)}.props`]: P("") }, /1\.\*/],
    ["conditional values", { "A.csproj": levels(8) }, /does not resolve/],
    ["values that double", { "A.csproj": doubling }, /does not resolve/],
    ["values of one another", { "A.csproj": cycle }, /does not resolve/],
    ["openings", { "A.csproj": project(PG(`<V>${"$(".repeat(120_000)}</V>`) + IG(V("$(V)"))) }, /does not resolve/],
    ["changes to every name", { "A.csproj": P(names.map((i) => `<PackageReference Include="N${i}" Version="1.0.0" /><PackageReference Update="@(PackageReference)" Version="1.${i}" />`).join("")) }, /more versions than this check follows/],
  ]) {
    const started = Date.now();
    assert.match(problems(files).join("\n"), want, name);
    assert.ok(Date.now() - started < 4000, `${name}: ${Date.now() - started} ms`);
  }
});

// From the second review: each "stops" restores 12.0.3, or the newest on the day, with dotnet 10.0.402.
const D = (requested, resolved = "13.0.3", type = "Direct") => ({ type, requested, resolved, contentHash: "x" });
const LOCKED = (deps, more = {}, version = 1) => JSON.stringify({ version, dependencies: { "net8.0": deps, ...more } });
const NJ = { "Newtonsoft.Json": D("[12.*, )") };
const TF8 = "<TargetFramework>net8.0</TargetFramework>";
const OTHER = (v = "13.0.3", more = "") => `<PackageReference Include="Other.Pkg" Version="${v}" ${more}/>`;
const LOCK_OF = (body, lock, props = TF8, file = "A.csproj") => ({ [file]: project(PG(props) + body), "packages.lock.json": lock });
const clear = (files, name) => assert.deepEqual([seen(files), problems(files)], [[], []], name);

test("a lockfile covers only where its frameworks and direct entries are exactly the project's", () => {
  const floats = IG(V("12.*"));
  clear(LOCK_OF(floats, LOCKED(NJ)), "control");
  clear(LOCK_OF(IG(V("12.*") + OTHER()), LOCKED({ ...NJ, "Other.Pkg": D("[13.0.3, )") })), "two");
  for (const [name, files] of [
    ["another reference", LOCK_OF(IG(V("12.*") + OTHER()), LOCKED(NJ))],
    ["another reference, in Directory.Build.props", { ...LOCK_OF(floats, LOCKED(NJ)), "Directory.Build.props": P(OTHER()) }],
    ["another reference, under a condition", LOCK_OF(IG(V("12.*") + OTHER("13.0.3", "Condition=\"'$(Q)' == ''\"")), LOCKED(NJ))],
    ["an entry too many", LOCK_OF(floats, LOCKED({ ...NJ, "Other.Pkg": D("[13.0.3, )") }))],
    ["another's request differs", LOCK_OF(IG(V("12.*") + OTHER()), LOCKED({ ...NJ, "Other.Pkg": D("[12.0.3, )", "12.0.3") }))],
    ["a framework too many", LOCK_OF(floats, LOCKED(NJ, { "net9.0": {} }))],
    ["a framework too few", LOCK_OF(floats, LOCKED(NJ), "<TargetFrameworks>net8.0;net9.0</TargetFrameworks>")],
    ["a framework under a condition", LOCK_OF(floats, LOCKED(NJ), `${TF8}<TargetFramework Condition="a">net9.0</TargetFramework>`)],
    ["a runtime identifier too many", LOCK_OF(floats, LOCKED(NJ, { "net8.0/linux-x64": {} }))],
    ["a runtime identifier too few", LOCK_OF(floats, LOCKED(NJ), `${TF8}<RuntimeIdentifiers>linux-x64</RuntimeIdentifiers>`)],
    ["a version NuGet does not know", LOCK_OF(floats, LOCKED(NJ, {}, 3))],
    ["a name twice", LOCK_OF(floats, LOCKED({ "newtonsoft.json": D("[11.0.0, )"), ...NJ }))],
    ["a type NuGet does not know", LOCK_OF(floats, LOCKED({ ...NJ, "Other.Pkg": D("[13.0.3, )", "13.0.3", "Nope") }))],
    ["a central entry too many", LOCK_OF(floats, LOCKED({ ...NJ, "Other.Pkg": D("[13.0.3, )", "13.0.3", "CentralTransitive") }))],
    ["an SDK package the project does not imply", LOCK_OF(floats, LOCKED({ ...NJ, "Microsoft.NET.ILLink.Tasks": D("[8.0.0, )", "8.0.0") }))],
    ["FSharp.Core of a .csproj", LOCK_OF(floats, LOCKED({ ...NJ, "FSharp.Core": D("[8.0.0, )", "8.0.0") }))],
    ["another case, which NuGet on Linux does not know", { "A.csproj": project(PG(TF8) + floats), "Packages.Lock.JSON": LOCKED(NJ) }],
    ["a name that is not resolved", LOCK_OF(IG(V("12.*") + '<PackageReference Include="$(Nope)" Version="1.0.0" />'), LOCKED(NJ))],
  ]) assert.match(problems(files).join("\n"), /Newtonsoft\.Json 12\.\*/, name);
  // What a transitive entry or a project's holds does not make it stale, and what the SDK adds is not the project's.
  for (const [name, files] of [
    ["a transitive entry", LOCK_OF(floats, LOCKED({ ...NJ, T: { type: "Transitive", resolved: "1.0.0" }, b: { type: "Project" } }))],
    ["trimmed", LOCK_OF(floats, LOCKED({ ...NJ, "Microsoft.NET.ILLink.Tasks": D("[8.0.0, )", "8.0.0") }), `${TF8}<PublishTrimmed>true</PublishTrimmed>`)],
    ["ahead of time", LOCK_OF(floats, LOCKED({ ...NJ, "Microsoft.NET.ILLink.Tasks": D("[8.0.0, )", "8.0.0"), "Microsoft.DotNet.ILCompiler": D("[8.0.0, )", "8.0.0") }), `${TF8}<PublishAot>true</PublishAot>`)],
    ["F#", LOCK_OF(floats, LOCKED({ ...NJ, "FSharp.Core": D("[8.0.0, )", "8.0.0") }), TF8, "A.fsproj")],
    ["netstandard2.0", LOCK_OF(floats, JSON.stringify({ version: 1, dependencies: { ".NETStandard,Version=v2.0": { ...NJ, "NETStandard.Library": D("[2.0.3, )", "2.0.3") } } }), "<TargetFramework>netstandard2.0</TargetFramework>")],
    ["net48", LOCK_OF(floats, JSON.stringify({ version: 1, dependencies: { ".NETFramework,Version=v4.8": { ...NJ, "Microsoft.NETFramework.ReferenceAssemblies": D("[1.0.3, )", "1.0.3") } } }), "<TargetFramework>net48</TargetFramework>")],
    ["two frameworks", LOCK_OF(floats, LOCKED(NJ, { "net9.0": NJ }), "<TargetFrameworks>net9.0;net8.0</TargetFrameworks>")],
    ["one framework's own reference", LOCK_OF(floats + `<ItemGroup Condition="'$(TargetFramework)' == 'net9.0'">${OTHER()}</ItemGroup>`, LOCKED(NJ, { "net9.0": { ...NJ, "Other.Pkg": D("[13.0.3, )") } }), "<TargetFrameworks>net9.0;net8.0</TargetFrameworks>")],
    ["runtime identifiers", LOCK_OF(floats, LOCKED(NJ, { "net8.0/linux-x64": {} }), `${TF8}<RuntimeIdentifiers>linux-x64</RuntimeIdentifiers>`)],
    ["the project's framework over Directory.Build.props'", { ...LOCK_OF(floats, LOCKED(NJ)), "Directory.Build.props": project(PG("<TargetFramework>net9.0</TargetFramework>")) }],
    ["frameworks over a framework", { ...LOCK_OF(floats, LOCKED(NJ, { "net9.0": NJ }), "<TargetFrameworks>net8.0;net9.0</TargetFrameworks>"), "Directory.Build.props": project(PG("<TargetFramework>net9.0</TargetFramework>")) }],
  ]) clear(files, name);
});

test("one version that a lockfile resolved to another is checked as written too, and a range with a top is the lockfile's", () => {
  for (const v of ["12.0.3", "[12.0.3]", "[12.0.3, )", "[12.0.3,12.0.3]"]) {
    const requested = /^\[12\.0\.3(?:\]|,12)/.test(v) ? "[12.0.3, 12.0.3]" : "[12.0.3, )";
    assert.deepEqual(seen(LOCK_OF(IG(V(v)), LOCKED({ "Newtonsoft.Json": D(requested) }))), ["A.csproj: Newtonsoft.Json@12.0.3"], v);
    clear(LOCK_OF(IG(V(v)), LOCKED({ "Newtonsoft.Json": D(requested, "12.0.3") })), v);
  }
  clear(LOCK_OF(IG(V("[12.0.0, 14)")), LOCKED({ "Newtonsoft.Json": D("[12.0.0, 14.0.0)") })), "a top");
  const central = { "A.csproj": project(PG(TF8) + IG(NOVERSION)), "Directory.Packages.props": P('<PackageVersion Include="Newtonsoft.Json" Version="12.0.3" />') };
  assert.deepEqual(seen({ ...central, "packages.lock.json": LOCKED({ "Newtonsoft.Json": D("[12.0.3, )") }, {}, 2) }), ["A.csproj: Newtonsoft.Json@12.0.3"]);
  // A stale one is no reason to pass it either.
  assert.deepEqual(seen(LOCK_OF(IG(V("12.0.3") + OTHER()), LOCKED({ "Newtonsoft.Json": D("[12.0.3, )") }))), ["A.csproj: Newtonsoft.Json@12.0.3", "A.csproj: Other.Pkg@13.0.3"]);
});

test("an import whose path is a function is read by the files it names, and named where there are none", () => {
  const imp = (p, more) => (v) => ({ "s/A.csproj": project(`<Import Project="${p}" />`), ...more(v) });
  const x = (f, more = {}) => (v) => ({ [f]: P(V(v)), ...more });
  for (const [name, files] of [
    ["Combine", imp("$([System.IO.Path]::Combine('$(MSBuildProjectDirectory)','x.y'))", x("s/x.y"))],
    ["Combine of parts", imp("$([System.IO.Path]::Combine('$(MSBuildProjectDirectory)', 'eng', 'x.y'))", x("s/eng/x.y"))],
    ["NormalizePath", imp("$([MSBuild]::NormalizePath(`$(MSBuildThisFileDirectory)`, `..\\eng\\x.y`))", x("eng/x.y"))],
    ["no quotes", imp("$([System.IO.Path]::Combine($(MSBuildProjectDirectory), x.y))", x("s/x.y"))],
    ["and the end of a path", imp("$([MSBuild]::EnsureTrailingSlash('$(MSBuildProjectDirectory)'))x.y", x("s/x.y"))],
    ["and the end of a name", imp("$([System.IO.Path]::Combine('$(MSBuildProjectDirectory)','re'))al.y", x("s/real.y"))],
    ["a wildcard", imp("$([System.IO.Path]::Combine('$(MSBuildProjectDirectory)','eng','*.y'))", x("s/eng/x.y"))],
    ["a property that is one", imp("$(D)", x("s/x.y", { "Directory.Build.props": project(PG("<D>$([System.IO.Path]::Combine('$(MSBuildProjectDirectory)','x.y'))</D>")) }))],
    ["a file above another directory", imp("$([MSBuild]::GetPathOfFileAbove('x.y', '$(MSBuildThisFileDirectory)sub'))", x("s/sub/x.y"))],
    ["a file above, by a property", imp("$([MSBuild]::GetPathOfFileAbove('$(Nm)', '$(MSBuildThisFileDirectory)'))", x("x.y", { "Directory.Build.props": project(PG("<Nm>x.y</Nm>")) }))],
    ["beside the SDK's path", imp("$([System.IO.Path]::Combine('$(MSBuildExtensionsPath)','$(MSBuildProjectDirectory)/x.y'))", x("s/x.y"))],
  ]) {
    assert.equal(OLD.test(seen(files("12.0.3")).join("\n")), true, name);
    assert.deepEqual([seen(files("13.0.3")).length, stops(files("13.0.3"))], [1, false], name);
  }
  // Not a file's name, and one a function may make another of.
  for (const p of ["$([System.IO.Path]::Combine('$(MSBuildProjectDirectory)','gone.y'))", "$([System.IO.Path]::Combine('$(MSBuildProjectDirectory)', $([System.String]::Concat('re', 'al.y'))))", "$([System.String]::Copy('$(MSBuildProjectDirectory)/deco.y').Replace('deco','real'))", "$([System.IO.Path]::Combine('$(MSBuildExtensionsPath)','$(MSBuildProjectDirectory)'))"]) {
    assert.match(problems({ "s/A.csproj": project(`<Import Project="${p}" />`), "s/al.y": P(""), "s/deco.y": P("") }).join(), /an import this does not resolve/, p);
  }
  // The SDK's own, and none above.
  for (const p of ["$([System.IO.Path]::Combine('$(MSBuildExtensionsPath)','x','gone.y'))", "$([MSBuild]::GetMSBuildExtensionsPath())/gone.y", "$([MSBuild]::GetPathOfFileAbove('gone.y', '$(MSBuildThisFileDirectory)../'))", "$(NuGetPackageRoot)x/gone.y"]) assert.deepEqual(problems({ "s/A.csproj": project(`<Import Project="${p}" />`) }), [], p);
});

test("a Remove is taken where it comes to one value", () => {
  const removed = (props) => ({ "A.csproj": project(PG(props) + IG(`${V("12.0.3")}<PackageReference Remove="$(X)" />${V("13.0.3")}`)) });
  assert.deepEqual(seen(removed("<X>Newtonsoft.Json</X>")), ["A.csproj: Newtonsoft.Json@13.0.3"]);
  for (const p of ['<X>Other.Pkg</X><X Condition="a">Newtonsoft.Json</X>', '<X Condition="a">Newtonsoft.Json</X>']) assert.deepEqual(seen(removed(p)), ["A.csproj: Newtonsoft.Json@12.0.3"], p);
});

test("what a target's task gives is named, and metadata without an Update is an Update of all", () => {
  const target = (x) => `<Target Name="T">${x}</Target>`;
  const item = (n) => ({ "A.csproj": project(PG("<K>PackageReference</K>") + target(`<CreateItem Include="a"><Output TaskParameter="Include" ItemName="${n}" /></CreateItem>`)) });
  for (const n of ["PackageReference", "packagereference", "PackageVersion", "GlobalPackageReference", "$(K)"]) assert.match(problems(item(n)).join(), /a target's task adds a (?:PackageReference|PackageVersion|GlobalPackageReference), which this does not read/, n);
  assert.match(problems(item("$(Nope)")).join(), /what a target's task sets, by a name this does not resolve/);
  assert.deepEqual(problems(item("Compile")), []);
  const property = (n, v = "$(V)") => ({ "A.csproj": project(PG("<V>13.0.3</V><K>V</K>") + IG(V(v)) + target(`<CreateProperty Value="12.0.3"><Output TaskParameter="Value" PropertyName="${n}" /></CreateProperty>`)) });
  assert.match(problems(property("V")).join(), /Newtonsoft\.Json \$\(V\): a property this does not resolve/);
  assert.match(problems(property("$(K)")).join(), /what a target's task sets/);
  for (const files of [property("Z"), property("V", "13.0.3")]) assert.deepEqual([seen(files), problems(files)], [["A.csproj: Newtonsoft.Json@13.0.3"], []]);
  // Named Output, and not a task's.
  assert.deepEqual(problems({ "A.csproj": project(IG('<Output ItemName="PackageReference" />')) }), []);
  const all = (x, ref = V("13.0.3"), more = {}) => ({ "A.csproj": project(IG(ref) + target(IG(x))), ...more });
  assert.deepEqual(seen(all("<PackageReference><Version>12.0.3</Version></PackageReference>")), ["A.csproj: Newtonsoft.Json@13.0.3", "A.csproj: Newtonsoft.Json@12.0.3"]);
  assert.deepEqual(seen(all("<PackageVersion><Version>12.0.3</Version></PackageVersion>", NOVERSION, CENTRAL)), ["A.csproj: Newtonsoft.Json@13.0.3", "A.csproj: Newtonsoft.Json@12.0.3"]);
  assert.deepEqual(seen(all("<PackageReference><PrivateAssets>all</PrivateAssets></PackageReference>")), ["A.csproj: Newtonsoft.Json@13.0.3"]);
});

test("a directory of a tool's is left out where git ignores it, and read where it does not", () => {
  for (const name of [".nuget", ".vs"]) {
    inDir({ [`${name}/A.csproj`]: P(REF), [`${name}/packages/x/x.props`]: P(REF) }, (dir) => {
      assert.deepEqual(nugetReferences(dir).map((e) => e.manifest), [`${name}/A.csproj`, `${name}/packages/x/x.props`]);
      spawnSync("git", ["-C", dir, "init", "-q"]);
      writeFileSync(path.join(dir, ".gitignore"), `${name}/\n`);
      assert.deepEqual([hasNugetManifest(nugetFiles(dir)), nugetReferences(dir)], [false, []]);
    });
  }
});

test("a default is left out only where an item reads the property itself", () => {
  const DEF = `<V Condition="'$(V)' == ''">12.0.3</V>`;
  const through = (w, v = "$(W)") => ({ "A.csproj": project(PG("<V>13.0.3</V>") + IG(V(v))), "Directory.Build.props": project(PG(DEF + w)) });
  for (const [w, v] of [["<W>$(V)</W>", "$(W)"], ["<W>$(V)</W><X>$(W)</X>", "$(X)"]]) assert.equal(OLD.test(seen(through(w, v)).join("\n")), true, w);
  assert.deepEqual(seen(through("<W>$(V)</W>", "$(V)")), ["A.csproj: Newtonsoft.Json@13.0.3"]);
  // Emptied, it is the default's again.
  for (const e of ["<V></V>", "<V>$(E)</V>"]) assert.equal(OLD.test(seen({ "A.csproj": project(PG(`<V>13.0.3</V>${e}${DEF}`) + IG(V("$(V)"))), "x.props": project(PG("<E>13.0.3</E>")) }).join("\n")), true, e);
});

test("a property that may have no value where it is read is empty there too", () => {
  const p = (props, body, more = {}) => ({ "A.csproj": project(PG(props) + IG(body)), ...more });
  const named = '<PackageReference Include="Newtonsoft$(M).Json" Version="12.0.3" />';
  const IF = (x) => `<M Condition="a">${x}</M>`;
  const else_ = (x) => ({ "unused.props": project(PG(`<M>${x}</M>`)) });
  for (const [name, files] of [
    ["only under a condition", p(IF("1"), V("$(M)12.0.3"))],
    ["only elsewhere", p("", V("$(M)12.0.3"), else_("1"))],
    ["after it is read", p("<W>$(M)12.0.3</W><M>1</M>", V("$(W)"))],
    ["in Directory.Build.targets, after it is read", p("<W>$(M)12.0.3</W>", V("$(W)"), { "Directory.Build.targets": project(PG("<M>1</M>")) })],
    ["in an import after it is read", { "A.csproj": project(`${PG("<W>$(M)12.0.3</W>")}<Import Project="m.props" />${IG(V("$(W)"))}`), "m.props": project(PG("<M>1</M>")) }],
    ["a name, under a condition", p(IF("Foo"), named)],
    ["a name, elsewhere", p("", named, else_("Foo"))],
    ["an override, central", p('<M Condition="a">13.0.3</M>', '<PackageReference Include="Newtonsoft.Json" VersionOverride="$(M)" />', { "Directory.Packages.props": P('<PackageVersion Include="Newtonsoft.Json" Version="12.0.3" />') })],
    ["an override under a condition, central", p("", '<PackageReference Include="Newtonsoft.Json"><VersionOverride Condition="a">13.0.3</VersionOverride></PackageReference>', { "Directory.Packages.props": P('<PackageVersion Include="Newtonsoft.Json" Version="12.0.3" />') })],
    ["an override written empty, central", p("", '<PackageReference Include="Newtonsoft.Json" VersionOverride="" />', { "Directory.Packages.props": P('<PackageVersion Include="Newtonsoft.Json" Version="12.0.3" />') })],
  ]) assert.equal(OLD.test(seen(files).join("\n")), true, name);
  // Set before it is read, whatever happens, it is not; and what is then no version or name is not one.
  for (const [name, files] of [
    ["before", p("<M>1</M><W>$(M)3.0.3</W>", V("$(W)"))],
    ["in Directory.Build.props", p("<W>$(M)3.0.3</W>", V("$(W)"), { "Directory.Build.props": project(PG("<M>1</M>")) })],
    ["by its default", p("<M Condition=\"'$(M)' == ''\">1</M><W>$(M)3.0.3</W>", V("$(W)"))],
    ["in an import before", { "A.csproj": project(`<Import Project="m.props" />${PG("<W>$(M)3.0.3</W>")}${IG(V("$(W)"))}`), "m.props": project(PG("<M>1</M>")) }],
    ["parts", p('<Ma>13</Ma><Mi Condition="a">0</Mi>', V("$(Ma).$(Mi).3"))],
    ["a whole version, for each framework", p("<M Condition=\"'$(TargetFramework)' == 'net8.0'\">13.0.3</M>", V("$(M)"))],
    ["a whole name", p('<M Condition="a">Newtonsoft</M>', '<PackageReference Include="$(M).Json" Version="13.0.3" />')],
    ["an override that is always set", p("<M>13.0.3</M>", '<PackageReference Include="Newtonsoft.Json" VersionOverride="$(M)" />', { "Directory.Packages.props": P('<PackageVersion Include="Newtonsoft.Json" Version="12.0.3" />') })],
  ]) assert.deepEqual([seen(files), problems(files)], [["A.csproj: Newtonsoft.Json@13.0.3"], []], name);
});

test("a response file that sets a property a file reads, or a restore goes by, or takes another, is named where a project is under it", () => {
  const at = (file, text, project_ = "s/A.csproj", more = {}) => problems({ [project_]: project(PG("<V>13.0.3</V>") + IG(V("$(V)"))), [file]: text, ...more }).join();
  const SETS = /it sets [^\n]* for every project under it, over what their files set/;
  for (const text of ["-p:V=12.0.3", "/property:V=1", "--p:V=1", '-"p":V=1', "-nologo -restoreProperty:V=1", "-RP:v=1", "# x\n-m\n-p:V=1\n", "-p:Q=1;V=1", "-p:Q=1,V=1", '-p:Q="a b;V=1"', '"-p:Q=a b;V=1"']) for (const file of ["Directory.Build.rsp", "s/directory.build.rsp", "MSBuild.rsp"]) assert.match(at(file, text), SETS, `${file} ${text}`);
  assert.match(at("Directory.Build.rsp", "@more.rsp"), /it takes MSBuild's options from another file/);
  for (const text of ["-nologo\n-m:4\n-v:m", "# -p:V=1", "", "-p:UseSharedCompilation=false", "-nologo -p:Q=1;W=2 -bl:x=y", "-p:LangVersion=latest;AssemblyVersion=1.0"]) assert.equal(at("Directory.Build.rsp", text), "", text);
  // Read in a condition, in a function, in a comment's midst, or by a file the project imports.
  for (const x of ['<PropertyGroup Condition="\'$(Q)\' == \'1\'"><Z>1</Z></PropertyGroup>', "<PropertyGroup><Z>$(Q.Replace('a', 'b'))</Z></PropertyGroup>", "<PropertyGroup><Z>$([System.String]::Copy('$( q )'))</Z></PropertyGroup>", "<PropertyGroup><Z>$(<!-- x -->Q)</Z></PropertyGroup>", '<Import Project="a.props" Condition="$(&#81;)" />']) assert.match(at("Directory.Build.rsp", "-p:Q=1", "s/A.csproj", { "Directory.Build.props": project(x) }), SETS, x);
  assert.match(at("Directory.Build.rsp", "-p:Q=1", "s/A.csproj", { "s/Directory.Build.props": project('<Import Project="q.props" />'), "s/q.props": project("<X Condition=\"'$(Q)'\" />") }), SETS);
  assert.equal(at("Directory.Build.rsp", "-p:Q=1", "s/A.csproj", { "t/q.props": project(PG("<Z>$(Q)</Z>")) }), "");
  // What NuGet, or what is imported, goes by.
  for (const n of ["ManagePackageVersionsCentrally", "NuGetLockFilePath", "TargetFrameworks", "RuntimeIdentifier", "DirectoryPackagesPropsPath", "ImportDirectoryBuildProps", "CustomAfterMicrosoftCommonTargets", "RestoreSources", "PublishAot", "BaseIntermediateOutputPath", "MSBuildProjectExtensionsPath", "FSharpCoreImplicitPackageVersion", "PackageId"]) assert.match(at("Directory.Build.rsp", `-p:${n}=1`), SETS, n);
  assert.match(at("Directory.Build.rsp", "-p:Whatever=eng/x.y", "s/A.csproj", { "eng/x.y": project("") }), SETS);
  assert.match(at("Directory.Build.rsp", "-p:%56=1"), /by a name this does not read/);
  assert.equal(at("t/Directory.Build.rsp", "-p:V=1"), "");
  assert.equal(problems({ "Directory.Build.rsp": "-p:V=1" }).join(), "");
});

test("a property whose value is an MSBuild file of the project is read as an import", () => {
  const names = (n, value, file = "x.txt", text = (v) => P(`<PackageReference Update="Newtonsoft.Json" Version="${v}" />`)) => (v) => ({ "A.csproj": project(PG(`<D>$(MSBuildProjectDirectory)/</D><${n}>${value}</${n}>`) + IG(V("13.0.3"))), [file]: text(v) });
  for (const [name, files] of [
    ["AfterMicrosoftNETSdkTargets", names("AfterMicrosoftNETSdkTargets", "$(MSBuildProjectDirectory)/x.txt")],
    ["LanguageTargets, .targets", names("LanguageTargets", "$(MSBuildThisFileDirectory)x.targets", "x.targets")],
    ["any name", names("Whatever", "$(MSBuildProjectDirectory)\\eng\\x", "eng/x")],
    ["by a function", names("Whatever", "$([System.IO.Path]::Combine('$(MSBuildProjectDirectory)','x.txt'))")],
  ]) {
    assert.equal(OLD.test(seen(files("12.0.3")).join("\n")), true, name);
    assert.deepEqual(problems(files("13.0.3")), [], name);
  }
  assert.equal(OLD.test(seen({ "A.csproj": project(PG("<D>$(MSBuildProjectDirectory)/</D><E>x.txt</E><W>$(D)$(E)</W>") + IG(V("13.0.3"))), "x.txt": P('<PackageReference Update="Newtonsoft.Json" Version="12.0.3" />') }).join("\n")), true);
  // No MSBuild file, and one that is not there.
  for (const [value, text] of [["x.txt", '<RuleSet><PackageReference Include="Newtonsoft.Json" Version="12.0.3" /></RuleSet>'], ["x.txt", "<Project "], ["gone.txt", "x"]]) assert.deepEqual([seen(names("CodeAnalysisRuleSet", `$(MSBuildProjectDirectory)/${value}`, "x.txt", () => text)("12.0.3")), problems(names("CodeAnalysisRuleSet", `$(MSBuildProjectDirectory)/${value}`, "x.txt", () => text)("12.0.3"))], [["A.csproj: Newtonsoft.Json@13.0.3"], []], value);
});

test("inputs made to take long for the second review's rules do not", () => {
  const many = (n, f) => Array.from({ length: n }, (_, i) => f(i)).join("");
  const soft = project(PG(many(60, (i) => `<P${i} Condition="c">${i}$(P${i + 1})$(P${i + 1})</P${i}>`) + '<P60 Condition="c">1</P60>') + IG(V("$(P0)")));
  const fn = (inner) => `<Import Project="$([System.IO.Path]::Combine(${inner}))" />`;
  const tree = Object.fromEntries(Array.from({ length: 800 }, (_, i) => [`f/${i}.y`, ""]));
  for (const [name, files, want] of [
    ["values that may be empty and double", { "A.csproj": soft }, /does not resolve/],
    ["imports by functions over many files", { "A.csproj": project(many(1500, (i) => fn(`'a${i}','*${i}*.y'`)) + IG(V("1.*"))), ...tree }, /1\.\*/],
    ["a long import by a function", { "A.csproj": project(fn("'a',".repeat(40_000)) + IG(V("1.*"))), ...tree }, /1\.\*/],
    ["functions that open and do not close", { "A.csproj": project(`<Import Project="${"$([".repeat(60_000)}" />${IG(V("1.*"))}`) }, /1\.\*/],
    ["texts that double in an import", { "A.csproj": project(PG(many(60, (i) => `<P${i}>$(P${i + 1})$(P${i + 1})</P${i}>`) + "<P60>$([x]::y())</P60>") + '<Import Project="$(P0)" />' + IG(V("1.*"))) }, /1\.\*/],
    ["a lockfile of many sections", LOCK_OF(IG(V("1.*")), JSON.stringify({ version: 1, dependencies: Object.fromEntries(Array.from({ length: 20_000 }, (_, i) => [`net8.0${".0".repeat(20)}/${i}`, {}])) })), /1\.\*/],
    ["a long framework", LOCK_OF(IG(V("1.*")), LOCKED({}, { [`net8.0-windows${".0".repeat(120_000)}1`]: {} }), `<TargetFramework>net8.0-windows${".0".repeat(400)}1</TargetFramework>`), /1\.\*/],
    ["a long response file", { "A.csproj": P(V("1.*")), "Directory.Build.rsp": `${" -".repeat(200_000)} -p:TargetFramework=1` }, /it sets TargetFramework/],
    ["a response file of many properties", { "A.csproj": P(V("1.*")), "Directory.Build.rsp": `-p:${many(50_000, (i) => `Q${i}=1;`)}TargetFramework=1` }, /it sets TargetFramework/],
    ["a function of many arguments", { "A.csproj": project(`<Import Condition="a" Project="$([System.IO.Path]::Combine(${"'a',(".repeat(50_000)}))" />` + IG(V("1.*"))) }, /1\.\*/],
    ["a chain of projects", { ...Object.fromEntries(Array.from({ length: 300 }, (_, i) => [`p${i}/P${i}.csproj`, project(PG(TF8) + IG(V("12.*") + (i < 299 ? `<ProjectReference Include="../p${i + 1}/P${i + 1}.csproj" />` : "")))])), ...Object.fromEntries(Array.from({ length: 300 }, (_, i) => [`p${i}/packages.lock.json`, LOCKED({ ...NJ, ...Object.fromEntries(Array.from({ length: 299 - i }, (_, k) => [`p${i + 1 + k}`, { type: "Project", dependencies: { "Newtonsoft.Json": "[12.*, )", ...(i + 1 + k < 299 ? { [`P${i + 2 + k}`]: "[1.0.0, )" } : {}) } }])) })])), "z/Z.csproj": P(V("1.*")) }, /^Newtonsoft\.Json 1\.\*$/],
    ["many properties over many projects", { "Directory.Build.props": project(PG(many(8000, (i) => `<Q${i}>$(MSBuildThisFileDirectory)q${i}.props</Q${i}>`))), ...Object.fromEntries(Array.from({ length: 150 }, (_, i) => [`s/p${i}/P.csproj`, P(V("1.*"))])) }, /1\.\*/],
  ]) {
    const started = Date.now();
    assert.match(problems(files).join("\n"), want, name);
    assert.ok(Date.now() - started < 4000, `${name}: ${Date.now() - started} ms`);
  }
});

// From the third review: each "stops" is one NuGet drops the lockfile for, and each other one it keeps it for, with dotnet 10.0.402.
test("a lockfile covers only where it has the projects this one references, as they are", () => {
  const ref = (p, more = "") => `<ProjectReference Include="${p}" ${more}/>`;
  const PRJ = (dependencies) => ({ type: "Project", ...(dependencies ? { dependencies } : {}) });
  const lib = (body = "", props = "") => project(PG(TF8 + props) + body);
  const a = (refs, entries, more = {}) => ({ "a/A.csproj": project(PG(TF8) + IG(V("12.*")) + IG(refs)), "a/packages.lock.json": LOCKED({ ...NJ, ...entries }), "b/B.csproj": lib(), "c/C.csproj": lib(), ...more });
  const B = ref("../b/B.csproj"), C = ref("../c/C.csproj"), pkg = (v = "1.0.0", more = "") => `<PackageReference Include="Other.Pkg" Version="${v}" ${more}/>`;
  const quiet = (files, name) => assert.deepEqual(problems(files), [], name);
  for (const [name, files] of [
    ["as it is", a(B, { b: PRJ() })],
    ["through another", a(B, { b: PRJ({ C: "[1.0.0, )" }), c: PRJ() }, { "b/B.csproj": lib(IG(C)) })],
    ["with its packages", a(B, { b: PRJ({ "other.pkg": "[1.0.0, )" }) }, { "b/B.csproj": lib(IG(pkg())) })],
    ["one no longer referenced", a("", { b: PRJ() })],
    ["one reached another way", a(B + C, { b: PRJ({ C: "[1.0.0, )" }), c: PRJ() }, { "b/B.csproj": lib(IG(C)) })],
    ["a package it no longer has", a(B, { b: PRJ({ "Other.Pkg": "[1.0.0, )" }) })],
    ["a package for itself alone", a(B, { b: PRJ() }, { "b/B.csproj": lib(IG(pkg("1.0.0", 'PrivateAssets="All" '))) })],
    ["a GlobalPackageReference", a(B, { b: PRJ() }, { "b/B.csproj": lib(IG('<GlobalPackageReference Include="Other.Pkg" Version="1.0.0" />')) })],
    ["a project it alone references", a(B, { b: PRJ() }, { "b/B.csproj": lib(IG(ref("../c/C.csproj", 'PrivateAssets="all" '))) })],
    ["no output of it", a(ref("../b/B.csproj", 'ReferenceOutputAssembly="False" '), {})],
    ["no output of it, an element", a('<ProjectReference Include="../b/B.csproj"><ReferenceOutputAssembly>false</ReferenceOutputAssembly></ProjectReference>', {})],
    ["not there", a(ref("../z/Z.csproj"), {})],
    ["a C++ project", a(ref("../b/B.vcxproj"), {}, { "b/B.vcxproj": project("") })],
    ["under its AssemblyName", a(B, { "foo.bar": PRJ() }, { "b/B.csproj": lib("", "<AssemblyName>Foo.Bar</AssemblyName>") })],
    ["under its PackageId", a(B, { "Foo.Id": PRJ() }, { "b/B.csproj": lib("", "<AssemblyName>Foo.Bar</AssemblyName><PackageId>Foo.Id</PackageId>") })],
    ["under a name by its own", a(B, { "co.b": PRJ() }, { "Directory.Build.props": project(PG("<AssemblyName>Co.$(MSBuildProjectName)</AssemblyName>")) })],
    ["removed", a(`${B}<ProjectReference Remove="..\\b\\B.csproj" />`, {})],
    ["itself", a(ref("A.csproj"), {})],
    ["by a wildcard", a(ref("../b/*.csproj"), { b: PRJ() })],
  ]) quiet(files, name);
  for (const [name, files] of [
    ["added", a(B, {})],
    ["another", a(C, { b: PRJ() })],
    ["added through another", a(B, { b: PRJ() }, { "b/B.csproj": lib(IG(C)) })],
    ["added to another, where both are", a(B + C, { b: PRJ(), c: PRJ() }, { "b/B.csproj": lib(IG(C)) })],
    ["a package it gets", a(B, { b: PRJ() }, { "b/B.csproj": lib(IG(pkg())) })],
    ["a package it gets in Directory.Build.props", a(B, { b: PRJ() }, { "b/Directory.Build.props": P(pkg()) })],
    ["a package the lockfile has as this one's", { ...a(B, { b: PRJ(), "Other.Pkg": D("[1.0.0, )", "1.0.0") }, { "b/B.csproj": lib(IG(pkg())) }), "a/A.csproj": project(PG(TF8) + IG(V("12.*") + pkg() + B)) }],
    ["a package at another version", a(B, { b: PRJ({ "Other.Pkg": "[1.0.0, )" }) }, { "b/B.csproj": lib(IG(pkg("1.1.0"))) })],
    ["a package at another central version", a(B, { b: PRJ({ "Other.Pkg": "[1.0.0, )" }) }, { "b/B.csproj": lib(IG('<PackageReference Include="Other.Pkg" />')), "b/Directory.Packages.props": P('<PackageVersion Include="Other.Pkg" Version="1.1.0" />') })],
    ["a package of a project through another", a(B, { b: PRJ({ C: "[1.0.0, )" }), c: PRJ() }, { "b/B.csproj": lib(IG(C)), "c/C.csproj": lib(IG(pkg())) })],
    ["PrivateAssets, the project's own reference", a(ref("../b/B.csproj", 'PrivateAssets="all" '), {})],
    ["no output by one, output by another", a(`${ref("../b/B.csproj", 'ReferenceOutputAssembly="false" ')}<ProjectReference Update="../b/B.csproj" ReferenceOutputAssembly="true" />`, {})],
    ["private by one, not by another", a(B, { b: PRJ() }, { "b/B.csproj": lib(IG(`${pkg("1.0.0", 'PrivateAssets="all" ')}<PackageReference Update="Other.Pkg" PrivateAssets="none" />`)) })],
    ["its own to a project, not by another", a(B, { b: PRJ() }, { "b/B.csproj": lib(IG(`${ref("../c/C.csproj", 'PrivateAssets="all" ')}<ProjectReference Update="../c/C.csproj" PrivateAssets="none" />`)) })],
    ["under another AssemblyName", a(B, { "foo.bar": PRJ() }, { "b/B.csproj": lib("", "<AssemblyName>Foo.Baz</AssemblyName>") })],
    ["under a name that is not certain", a(B, { b: PRJ() }, { "b/B.csproj": lib("", '<AssemblyName Condition="a">Foo</AssemblyName>') })],
    ["by a wildcard", a(ref("../b/*.csproj"), {})],
    ["by a property", a(ref("$(D)\\B.csproj"), {}, { "Directory.Build.props": project(PG("<D>..\\b</D>")) })],
    ["by one of a list", a(ref("../z/Z.csproj;../b/B.csproj"), {})],
    ["by another item", a(ref("@(Mine)"), {})],
    ["in Directory.Build.props", a("", {}, { "a/Directory.Build.props": P(ref("$(MSBuildThisFileDirectory)../b/B.csproj")) })],
    ["in Directory.Build.targets", a("", {}, { "a/Directory.Build.targets": P(B) })],
    ["removed before it is there", a(`<ProjectReference Remove="../b/B.csproj" />${B}`, {})],
    ["a project of another kind", a(ref("../b/B.sqlproj"), {}, { "b/B.sqlproj": '<Project Sdk="x" />' })],
  ]) assert.deepEqual(problems(files), ["Newtonsoft.Json 12.*"], name);
  // A lockfile's one resolved version, where it is another's: checked as written.
  assert.deepEqual(seen({ ...a(B, {}), "a/A.csproj": project(PG(TF8) + IG(V("13.0.3") + B)), "a/packages.lock.json": LOCKED({ "Newtonsoft.Json": D("[13.0.3, )") }) }), ["a/A.csproj: Newtonsoft.Json@13.0.3"]);
});

test("an optional import by a function, of a file no file of the project is named as, is nothing", () => {
  const imp = (p, condition = "Exists('local.props')", more = {}) => ({ "s/A.csproj": project(`<Import Project="${p}" ${condition === null ? "" : `Condition="${condition}" `}/>${IG(V("13.0.3"))}`), ...more });
  const NP = "$([MSBuild]::NormalizePath('$(MSBuildThisFileDirectory)', 'local.props'))";
  for (const p of [NP, "$([System.IO.Path]::Combine('$(MSBuildProjectDirectory)','eng','local.props'))", "$([System.IO.Path]::Combine($(Nope), 'eng\\local.props'))", "$([System.IO.Path]::GetFullPath('local.props'))", "$([MSBuild]::EnsureTrailingSlash('$(MSBuildProjectDirectory)'))local.props", "$([MSBuild]::GetDirectoryNameOfFileAbove($(MSBuildThisFileDirectory), 'x.json'))/eng/local.props"]) {
    assert.deepEqual(problems(imp(p)), [], p);
    assert.match(problems(imp(p, null)).join(), /an import this does not resolve/, `${p}, whatever happens`);
    assert.equal(stops({ ...imp(p), "t/x/local.props": P(V("12.0.3")) }) || /not resolve/.test(problems({ ...imp(p), "t/x/local.props": P(V("12.0.3")) }).join()), true, `${p}, and a file of the name`);
  }
  // Under a group's condition; in a directory this does not list; out of the project.
  assert.deepEqual(problems({ "s/A.csproj": project(`<ImportGroup Condition="a"><Import Project="${NP}" /></ImportGroup>${IG(V("13.0.3"))}`) }), []);
  assert.equal(OLD.test(seen(imp("$([MSBuild]::NormalizePath('$(MSBuildThisFileDirectory)', 'node_modules', 'local.props'))", "a", { "s/node_modules/local.props": P(V("12.0.3")) })).join("\n")), true);
  inDir({ "out/local.props": P(V("12.0.3")), ...Object.fromEntries(Object.entries(imp("$([MSBuild]::NormalizePath('$(MSBuildThisFileDirectory)', '../../out/local.props'))", "a")).map(([k, t]) => [`in/${k}`, t])) }, (dir) => {
    assert.match(nugetReferences(path.join(dir, "in")).flatMap((e) => e.unread).join(), /it imports \.\.\/out\/local\.props, which is outside the project/);
  });
  // Another function may make another name of it, and a name that is not written is not known.
  for (const p of ["$([MSBuild]::NormalizePath('$(MSBuildThisFileDirectory)', 'locAl.props').Replace('A', 'x'))", "$([MSBuild]::NormalizePath('$(MSBuildThisFileDirectory)', $([System.String]::Copy('local.props'))))", "$([MSBuild]::NormalizePath('$(MSBuildThisFileDirectory)', '$(Nope)'))", "$([MSBuild]::NormalizePath('$(MSBuildThisFileDirectory)', 'local.*'))", "$([System.IO.Path]::GetDirectoryName('local.props/x'))", "$([System.IO.Path]::Combine('a','local.props')[0])", "build/$([MSBuild]::IsOSPlatform('Windows')).props"]) assert.match(problems(imp(p)).join(), /an import this does not resolve/, p);
});

// From the third review: a file the scan was to read and did not find takes no other file's findings.
test("a lockfile that is gone when it is scanned is an error, not another file's findings", () => {
  const lock = (name, version) => JSON.stringify({ version: 1, dependencies: { "net8.0": { [name]: { type: "Direct", requested: `[${version}, )`, resolved: version, contentHash: "x" } } } });
  const project = (name, version) => `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup><ItemGroup><PackageReference Include="${name}" Version="${version}" /></ItemGroup></Project>`;
  inDir({ "A/A.csproj": project("Safe.Pkg", "1.0.0"), "A/packages.lock.json": lock("Safe.Pkg", "1.0.0"), "C/C.csproj": project("Bad.Pkg", "1.0.0"), "C/packages.lock.json": lock("Bad.Pkg", "1.0.0") }, (dir) => {
    // osv-scanner's part: Bad.Pkg has a high finding, where it is.
    const run = (_, args) => {
      const locks = args.filter((a, i) => args[i - 1] === "-L");
      return { status: 1, stdout: JSON.stringify({ results: locks.map((l) => ({ source: { path: l, type: "lockfile" }, packages: /Bad\.Pkg/.test(readFileSync(l, "utf8")) ? [{ package: { name: "Bad.Pkg", version: "1.0.0", ecosystem: "NuGet" }, vulnerabilities: [{ id: "STUB-1", affected: [] }], groups: [{ ids: ["STUB-1"], max_severity: "8.0" }] }] : [] })) }) };
    };
    const summarize = (osv) => ({ high: (osv.results || []).flatMap((x) => x.packages.flatMap((p) => p.groups.map((g) => ({ package: p.package.name, version: p.package.version, id: g.ids[0] })))) });
    const files = nugetFiles(dir);
    const ok = scanNuget(dir, { summarize, run, files });
    assert.deepEqual(ok.locks.map((l) => [l.lock, l.findings.map((f) => f.package)]), [["A/packages.lock.json", []], ["C/packages.lock.json", ["Bad.Pkg"]]]);
    // B's is gone between the walk and the scan.
    const gone = scanNuget(dir, { summarize, run, files: { ...nugetFiles(dir), locks: ["A/packages.lock.json", "B/packages.lock.json", "C/packages.lock.json"] } });
    assert.match(gone.error ?? "", /B\/packages\.lock\.json/, JSON.stringify(gone.locks?.map((l) => [l.lock, l.findings])));
  });
});

// TMPDIR, for the length of fn, a regular file, so that no temporary directory can be made under it;
// or with `full`, a directory of the test's own where fs[full.name] fails with ENOSPC for a path
// through a directory whose name starts with full.prefix: a disk that fills once the directory is made.
function underTmpdir({ full = null } = {}, fn) {
  const own = mkdtempSync(path.join(tmpdir(), "tmpdir-test-"));
  const at = full ? own : path.join(own, "tmp");
  if (!full) writeFileSync(at, "a file, not a directory\n");
  const saved = process.env.TMPDIR;
  const real = full && fsModule[full.name];
  if (full) {
    fsModule[full.name] = (...args) => {
      if (args.some((a) => typeof a === "string" && a.split(path.sep).some((part) => part.startsWith(full.prefix)))) {
        throw Object.assign(new Error("ENOSPC: no space left on device"), { code: "ENOSPC" });
      }
      return real(...args);
    };
    syncBuiltinESMExports();
  }
  process.env.TMPDIR = at;
  const done = () => {
    if (saved === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = saved;
    if (full) {
      fsModule[full.name] = real;
      syncBuiltinESMExports();
    }
    rmSync(own, { recursive: true, force: true });
  };
  let r;
  try {
    r = fn(at);
  } catch (e) {
    done();
    throw e;
  }
  if (r && typeof r.then === "function") return r.finally(done);
  done();
  return r;
}

// A temporary directory for the references that cannot be made, or written in, is an error naming it,
// which the gate reports as could-not-run; nothing is left behind.
test("with no temporary directory for the references, the scan is an error naming it, and nothing is left behind", () => {
  inDir({ "App/App.csproj": proj(`    <PackageReference Include="Newtonsoft.Json" Version="12.0.1" />`) }, (dir) => {
    let ran = 0;
    const run = () => (ran++, { status: 0, stdout: JSON.stringify({ results: [{ packages: [] }] }) });
    const summarize = () => ({ high: [] });
    underTmpdir({}, (file) => assert.equal(scanNuget(dir, { summarize, run }).error, `could not make a temporary directory under ${file} (ENOTDIR)`));
    for (const name of ["mkdirSync", "writeFileSync"]) {
      underTmpdir({ full: { name, prefix: "wolfproof-nuget-" } }, (own) => {
        assert.equal(scanNuget(dir, { summarize, run }).error, `could not write a file in a temporary directory under ${own} (ENOSPC)`, name);
        assert.deepEqual(readdirSync(own), [], name);
      });
    }
    assert.equal(ran, 0, "osv-scanner is not run");
    assert.equal(scanNuget(dir, { summarize, run }).error, undefined, "with a directory, it scans");
    assert.equal(ran, 1);
  });
});
