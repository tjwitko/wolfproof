import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync, symlinkSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import path from "path";

import { nugetVersion, nugetReferences, nugetFiles, hasNugetManifest, packageKey, parseXml } from "./nuget.mjs";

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
  // A tool's packages are not.
  assert.deepEqual(seen({ ...none, ".nuget/packages/x/x.props": P(REF) }), []);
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
  const lock = (requested, fw = "net8.0", more = {}) => JSON.stringify({ version: 1, dependencies: { [fw]: { "Newtonsoft.Json": { type: "Direct", requested, resolved: "13.0.3", ...more } } } });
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
