import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync } from "fs";
import { tmpdir } from "os";
import path from "path";

import { nugetVersion, nugetReferences, nugetFiles } from "./nuget.mjs";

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
    assert.deepEqual(nugetFiles(dir), { projects: ["Api/Api.csproj", "Cpm/Web/Web.csproj", "Locked/Locked.fsproj"], packagesConfig: ["Legacy/packages.config"], central: ["Cpm/Directory.Packages.props"], buildProps: ["Directory.Build.props"], locks: ["Locked/packages.lock.json"] });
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
