// Which Go image build_check compiles a project in.
//
// It was golang:1.22, fixed, with the image's GOTOOLCHAIN=local, so every go.mod asking for a newer
// Go failed as "go.mod requires go >= 1.27.1 (running go 1.22.12)" -- reported as the project's build
// errors, which block. Go 1.22 reached end of life in 2025-02. A builder that rewrote its go.mod to
// `go 1.22` and re-resolved its modules to get past it shipped older modules than it had chosen.
//
// The `go` line of the root go.mod (and go.work, when there is one) is the version the code
// requires; the go command refuses an older toolchain and accepts any newer one. So the image is the
// newest Go release line agent/eol-data.mjs knows (refreshed at every release), unless the project
// requires a newer one, in which case it is exactly the version the `go` line names. A `toolchain`
// line is a preference, not a requirement, and is not read.
//
// go.mod is the project's text and the image tag is built from it, so the version must be a plain
// release number before it becomes one; anything else is a check that could not run. The repository
// is always the official `golang` image: only the tag comes from the project.
import { readFileSync } from "fs";
import path from "path";

import { EOL } from "./eol-data.mjs";

export const GO_IMAGE_REPOSITORY = "golang";
const RELEASE = /^\d+\.\d+(\.\d+)?$/;

const parts = (v) => v.split(".").map(Number);
/** Compares two release numbers, missing parts as 0. */
export function compareGo(a, b) {
  const [x, y] = [parts(a), parts(b)];
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = (x[i] ?? 0) - (y[i] ?? 0);
    if (d) return d;
  }
  return 0;
}

/** The newest Go release line in the end-of-life data, e.g. "1.27", or null. */
export function newestGoLine(eol = EOL) {
  const lines = (eol?.golang || []).map((c) => String(c?.cycle ?? "")).filter((c) => /^\d+\.\d+$/.test(c));
  return lines.length ? lines.reduce((a, b) => (compareGo(a, b) >= 0 ? a : b)) : null;
}

/** The values of the `go` lines in a go.mod or go.work's text. */
export function goLines(text) {
  return [...String(text).matchAll(/^[ \t]*go[ \t]+(\S+?)[ \t]*(?:\/\/.*)?$/gm)].map((m) => m[1]);
}

/**
 * The image to build `projectDir` in: { image } or { error }, the error saying why no image was
 * chosen, for a COULD NOT RUN line.
 */
export function goBuildImage(projectDir, { eol = EOL, modules = [] } = {}) {
  const newest = newestGoLine(eol);
  if (!newest) return { error: "the end-of-life data names no Go release, so no image could be chosen" };
  let required = null;
  // `modules`: the directories of the modules built below a root with no go.mod, each asking for its own Go.
  for (const name of ["go.work", "go.mod", ...modules.map((m) => path.join(m, "go.mod"))]) {
    let text;
    try {
      text = readFileSync(path.join(projectDir, name), "utf8");
    } catch (e) {
      if (e?.code === "ENOENT") continue;
      return { error: `${name} could not be read (${e?.code || e?.message})` };
    }
    for (const v of goLines(text)) {
      if (!RELEASE.test(v)) {
        return { error: `the go line in ${name} names ${JSON.stringify(v.slice(0, 40))}, which is not a Go release number an image can be chosen for` };
      }
      if (!required || compareGo(v, required) > 0) required = v;
    }
  }
  const tag = required && compareGo(required, newest) > 0 ? required : newest;
  return { image: `${GO_IMAGE_REPOSITORY}:${tag}`, required };
}
