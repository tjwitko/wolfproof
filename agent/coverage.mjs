// Source in languages no language-aware check reads.
//
// A Rust project exited 0. Each check that reads code said "not checked — no source files in a
// language this check recognises", as one advisory among several, and the verdict line said nothing
// blocking. True, and it reads as a pass: a reader who stops at the verdict has no way to learn that
// none of the code was looked at. The project-wide scans -- secrets, dependencies, infrastructure --
// still apply to such a project, which is why this is a line above the verdict rather than an exit 3:
// the gate ran; it just could not read the code it was given.
//
// Shell is deliberately not listed. Nearly every repository carries scripts, and a line that appears
// everywhere is a line nobody reads. The languages here are the ones a project's application code is
// written in.
import { readdirSync, statSync, lstatSync, accessSync, constants } from "fs";
import { spawnSync } from "child_process";
import { gitEnv } from "../lib/git-guard.mjs";
import path from "path";

import { SKIP_DIRS } from "./skip-dirs.mjs";
import { isDeclaredFixture, markerSteps } from "./fixture-markers.mjs";
import { READ_EXT, TEST_EXT, MAX_FILE_BYTES, readSource, readingMediaOnly, readsMediaOnly } from "./source-files.mjs";
import { SAST_EXT, MAX_FILE_BYTES as SAST_MAX_BYTES } from "./sast.mjs";
import { LOCKFILES } from "./lockfiles.mjs";

export const UNREAD_LANGUAGES = {
  ".swift": "Swift",
  ".scala": "Scala",
  ".ex": "Elixir",
  ".exs": "Elixir",
  ".dart": "Dart",
  ".lua": "Lua",
  ".pl": "Perl",
  ".vue": "Vue",
  ".svelte": "Svelte",
};

// The code languages among the extensions the checks do read; configuration and SQL are read too,
// but are not what "most of the source" means.
// Every extension a language-aware check reads. Taken from sast's list rather than kept here: this file
// once called .jsx unread while sast was reading it, which is the drift a second list invites.
const READ_CODE = [...new Set([...READ_EXT, ...SAST_EXT])].filter((e) => ![".sql", ".tf", ".tfvars", ".yaml", ".yml"].includes(e));

// Every extension some check reads, including the configuration ones: a file with one of these that
// is over its limit, or cannot be opened, is skipped by the checks that would have read it.
const READ_ANY = new Set([...READ_EXT, ...SAST_EXT]);

// Two limits, and which applies depends on who reads the file. The checks that read source
// themselves stop at 512 KB, and between them they read the extensions in TEST_EXT (each walker
// keeps its own list, every one a subset of it). Injection reads up to 1 MB, and for C and C++ it
// is the only reader, so a 700 KB C file was read by everything that reads C and is not skipped at
// all -- the first version of this list named it anyway.
const SOURCE_CHECKS = "Authentication, code quality, immutability, retention, secret rotation, the manifest contract and the test check";
const CONFIG_CHECKS = "Immutability, retention, the Kubernetes manifest check and the IAM and manifest contracts";
const limitFor = (ext) => (TEST_EXT.has(ext) ? MAX_FILE_BYTES : SAST_MAX_BYTES);
const limitName = (bytes) => (bytes >= 1024 * 1024 ? `${bytes / (1024 * 1024)} MB` : `${bytes / 1024} KB`);

// The language of each code file some check reads. A check that reads some of these and not others
// cannot vouch for a project holding the others: authentication reads Python and not C#.
export const READ_LANGUAGES = {
  ".py": "Python", ".go": "Go", ".java": "Java", ".rb": "Ruby", ".cs": "C#", ".rs": "Rust",
  ".js": "JavaScript/TypeScript", ".mjs": "JavaScript/TypeScript", ".cjs": "JavaScript/TypeScript",
  ".jsx": "JavaScript/TypeScript", ".ts": "JavaScript/TypeScript", ".tsx": "JavaScript/TypeScript",
  ".c": "C/C++", ".h": "C/C++", ".cc": "C/C++", ".cpp": "C/C++", ".cxx": "C/C++", ".hpp": "C/C++", ".hh": "C/C++",
  ".php": "PHP", ".kt": "Kotlin",
};

/**
 * `languages` counts every code file by language, read or not. `skipped` lists the files of a kind
 * some check reads that a check which reads that kind did not read: over the limit (`bytes`), or
 * not readable. Each check skipped them quietly, and a project whose only source file was 545 KB
 * was reported by four checks as having no source files at all.
 *
 * `code` is true for a code file that is there and was skipped; the gate reports those as
 * could-not-run (`skippedCodeLine`), and the rest -- YAML, SQL, Terraform, a link to nothing -- stay
 * a line above the verdict (`skippedFilesLine`). `readBy` names the check that did read a file the
 * others skipped: injection, for a file between the two limits.
 *
 * `unreadDirs` lists the directories the walk could not list, each with the reason. Every walker in
 * the checks skips such a directory as it skips one that is empty: a project whose only Python file
 * had a syntax error, under a directory that could be listed and not entered, exited 0 with nothing
 * said. The gate reports them as could-not-run (`unreadDirsLine`), except one git ignores and tracks
 * nothing under (`ignored`, see `ignoredByGit`), which is a line above the verdict
 * (`ignoredDirsLine`).
 *
 * A lockfile is not listed. `pnpm-lock.yaml` has an extension the manifest checks read and is
 * routinely over 512 KB, and the dependency scanner, whose file it is, reads it at any size: the
 * first version of this list called a 624 KB lockfile unread code, on every run.
 *
 * `literals` lists the code files over the limit that the checks read without the text of their
 * longest string literals (readSource, agent/literals.mjs), with how many were left out. They are not
 * in `skipped`: every check read their code. The gate names them above the verdict (`literalsLine`).
 * @returns {{ literals: { file: string, bytes: number, literals: number }[], unread: { language: string, files: number }[], unreadFiles: number, readFiles: number, mostlyUnread: boolean, languages: Record<string, number>, skipped: { file: string, bytes: number | null, why: string, code: boolean, readBy: string | null }[], unreadDirs: { dir: string, why: string, ignored: boolean }[] }}
 */
export function sourceCoverage(projectDir) {
  const unread = new Map();
  const languages = {};
  const skipped = [];
  const literals = [];
  const unreadDirs = [];
  let readFiles = 0;
  const walk = (dir) => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch (e) {
      // Gone since it was listed is nothing to read. Anything else holds files no check read.
      if (e?.code !== "ENOENT") {
        const rel = path.relative(projectDir, dir) || ".";
        unreadDirs.push({ dir: rel, why: `not readable (${e?.code || e?.message})`, ignored: ignoredByGit(projectDir, rel) });
      }
      return;
    }
    for (const e of entries) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name) && !isDeclaredFixture(full)) walk(full);
        continue;
      }
      const ext = path.extname(e.name);
      if (READ_ANY.has(ext) && !LOCKFILES.includes(e.name)) {
        const skip = skippedWhy(full, ext);
        if (skip?.literals) literals.push({ file: path.relative(projectDir, full), bytes: skip.bytes, literals: skip.literals });
        else if (skip) {
          skipped.push({ file: path.relative(projectDir, full), ...skip });
          continue;
        }
      }
      if (READ_CODE.includes(ext)) readFiles++;
      const language = UNREAD_LANGUAGES[ext];
      if (language) unread.set(language, (unread.get(language) || 0) + 1);
      const any = language || READ_LANGUAGES[ext];
      if (any) languages[any] = (languages[any] || 0) + 1;
    }
  };
  walk(projectDir);
  const list = [...unread].map(([language, files]) => ({ language, files })).sort((a, b) => b.files - a.files);
  const unreadFiles = list.reduce((n, l) => n + l.files, 0);
  skipped.sort((a, b) => a.file.localeCompare(b.file));
  literals.sort((a, b) => a.file.localeCompare(b.file));
  unreadDirs.sort((a, b) => a.dir.localeCompare(b.dir));
  return { unread: list, unreadFiles, readFiles, mostlyUnread: unreadFiles > readFiles, languages, skipped, literals, unreadDirs };
}

// Why a check that reads this kind of file did not read this one, or null. The same test every
// source walker applies: its size against the limit, and whether it can be opened at all. A file
// over the limit is read only to ask readSource whether the checks read it without its longest string
// literals, and then the answer is { bytes, literals }: read.
function skippedWhy(full, ext) {
  const code = READ_CODE.includes(ext);
  let bytes;
  try {
    bytes = statSync(full).size;
  } catch (e) {
    // A link whose target is not there is not code that went unread: there is nothing to read. It
    // is still named, because a walker that follows links met it and moved on.
    if (e?.code === "ENOENT" && isLink(full)) return { bytes: null, why: "a symbolic link to a file that is not there", code: false, readBy: null };
    return { bytes: null, why: `not readable (${e?.code || e?.message})`, code, readBy: null };
  }
  const limit = limitFor(ext);
  // A file default mode reads without its base64 or hex, and factory mode does not: said, so the
  // reason is not taken for its size alone.
  let mediaOnlySkipped = false;
  if (bytes > limit && limit === MAX_FILE_BYTES) {
    let read = null;
    try {
      read = readSource(full, limit);
      mediaOnlySkipped = !read && readsMediaOnly() && Boolean(readingMediaOnly(false, () => readSource(full, limit)));
    } catch {
      /* not readable: said below, as for any file */
    }
    if (read) return { bytes, literals: read.literals };
  }
  if (bytes > limit) {
    const readBy = limit < SAST_MAX_BYTES && SAST_EXT.has(ext) && bytes <= SAST_MAX_BYTES ? "injection" : null;
    const why = mediaOnlySkipped
      ? `over the ${limitName(limit)} limit with its base64 or hex strings; factory mode reads a file without them only when they decode to images, fonts, PDF, audio or video`
      : `over the ${limitName(limit)} limit`;
    return { bytes, why, code, readBy };
  }
  try {
    accessSync(full, constants.R_OK);
  } catch (e) {
    return { bytes, why: `not readable (${e?.code || e?.message})`, code, readBy: null };
  }
  return null;
}

function isLink(full) {
  try {
    return lstatSync(full).isSymbolicLink();
  } catch {
    return false;
  }
}

const kb = (n) => `${Math.round(n / 1024)} KB`;

/** The sentence for code in languages nothing reads, or null. Factory mode's `unread-code` advisory. */
export function unreadLanguagesLine(cov) {
  if (!cov || cov.unreadFiles === 0) return null;
  const what = cov.unread.map((l) => `${l.files} ${l.language}`).join(", ");
  return cov.mostlyUnread
    ? `MOST OF THIS PROJECT'S SOURCE WAS NOT READ: ${what} file(s), against ${cov.readFiles} in languages the checks read. ` +
        `No language-aware check reads these, so the verdict says nothing about that code — only the project-wide scans (secrets, dependencies, infrastructure) apply to it.`
    : `${what} file(s) were not read — no language-aware check reads them, so the verdict says nothing about that code. ` +
        `Only the project-wide scans (secrets, dependencies, infrastructure) apply to it.`;
}

const named = (list) =>
  list
    .slice(0, 5)
    .map((s) => {
      const size = s.bytes !== null && s.why.startsWith("over") ? `${kb(s.bytes)}, ` : "";
      return `${s.file} (${size}${s.why}${s.readBy ? `; within ${s.readBy}'s ${limitName(SAST_MAX_BYTES)}` : ""})`;
    })
    .join(", ") + (list.length > 5 ? `, +${list.length - 5} more` : "");

/**
 * The sentence for code files the source checks did not read, or null. The gate's could-not-run
 * entry, in both modes: a 600 KB server.js with an open DELETE /admin route exited 0 with this as a
 * line above the verdict, and a line is not a verdict. An unreadable Dockerfile is the precedent.
 */
export function skippedCodeLine(cov) {
  const code = (cov?.skipped || []).filter((s) => s.code);
  if (!code.length) return null;
  return (
    `${code.length} code file(s) were not read by the checks that read their language: ${named(code)}. ` +
    `${SOURCE_CHECKS} stop at ${limitName(MAX_FILE_BYTES)}; injection reads up to ${limitName(SAST_MAX_BYTES)} and is the only check that reads C and C++. ` +
    `A check that skipped a file says nothing about its code, and says "no source files" when these were the only ones. ` +
    `If it is build output, add the directory the build writes it to to .gitignore and take the file out of git (git rm --cached): ` +
    `a fresh checkout, such as CI's, then does not hold it, though a working tree that has built it still does. ` +
    `Otherwise split the file; or, if it is generated or vendored, move it under dist/ or build/. ${markerSteps(code.map((s) => s.file))}`
  );
}

/**
 * The sentence for code files over the limit that the checks read without their longest string
 * literals, or null. A line above the verdict in both modes; in factory mode the
 * `read-without-literals` advisory, information. Named, not silent: the checks read the code and not
 * what those strings hold, which no check decodes. The secret scan reads every file whole.
 */
export function literalsLine(cov) {
  const list = cov?.literals || [];
  if (!list.length) return null;
  const files = list
    .slice(0, 5)
    .map((l) => `${l.file} (${kb(l.bytes)}, ${l.literals} string literal${l.literals === 1 ? "" : "s"})`)
    .join(", ") + (list.length > 5 ? `, +${list.length - 5} more` : "");
  return (
    `${list.length} code file(s) over ${limitName(MAX_FILE_BYTES)} were read without their string contents: ${files}. ` +
    `The checks read their code, with the text of their longest base64 or hex literals replaced on the same lines, so line numbers hold; ` +
    `what those strings hold was not read, except by the secret scan, which reads every file whole.`
  );
}

/**
 * The sentence for directories no check could list, or null. The gate's could-not-run entry, in both
 * modes, like a skipped code file: whatever is under one was read by nothing.
 */
export function unreadDirsLine(cov) {
  const dirs = (cov?.unreadDirs || []).filter((d) => !d.ignored);
  if (!dirs.length) return null;
  const listed = dirs.slice(0, 5).map((d) => `${d.dir === "." ? "the project directory" : `${d.dir}/`}, ${d.why}`).join("; ") + (dirs.length > 5 ? `, +${dirs.length - 5} more` : "");
  return (
    `${dirs.length} director${dirs.length === 1 ? "y" : "ies"} could not be listed, so no check read the files in ${dirs.length === 1 ? "it" : "them"}: ${listed}. ` +
    `A check that cannot list a directory says nothing about the code in it, and says "no source files" when that was the only code. ` +
    `Make it readable by the user the gate runs as, or remove it.`
  );
}

/**
 * Whether git's ignore rules ignore the directory `dir` itself, asked of the git invocation
 * `gitArgs` selects (`-C <project>`, or a git dir and another work tree). False whenever git
 * cannot say.
 *
 * Asked both ways, and true only when both say so. `check-ignore -- dir/` alone is also 0 when the
 * rules ignore what is in the directory and not the directory: `*` with `!dir/`, or `dir/*`. Git
 * descends into such a directory, and a negation can take a file back out. Measured with git
 * 2.50.1 on `*`, `!vendor_src/`, `!*.js`: 0 with the slash, the negation without it, and
 * `git status` lists vendor_src/v.js as untracked. A directory the gate cannot list was set aside
 * as ignored on that answer from v1.16.5 on. Without the slash git answers for the directory
 * itself, which it does not descend into once ignored, so nothing under it can be taken back out.
 *
 * The directory has to exist where git is asked: a directory-only pattern (`!*` with a trailing
 * slash) applies to the path only when it is a directory on disk.
 */
export function gitIgnoresDir(gitArgs, dir) {
  const ask = (p) => spawnSync("git", [...gitArgs, "check-ignore", "-q", "--", p], { encoding: "utf8", env: gitEnv(gitArgs), timeout: 30_000 }).status === 0;
  return ask(dir) && ask(`${dir}/`);
}

/**
 * Whether git ignores the directory `rel` under `projectDir` (the directory itself, gitIgnoresDir)
 * and tracks nothing under it. False outside a git work tree, for the project directory itself,
 * and whenever git cannot say.
 *
 * A directory that cannot be listed is could-not-run, but every run of a project with a
 * docker-compose bind mount (`./data/postgres`, owned by the container's user, mode 700, ignored)
 * then exited 3, and the only way out was sudo chmod or moving the volume. Nothing git ignores is
 * in the project's history or in a checkout CI makes, so not reading it is said, not judged. A
 * directory git tracks anything under, even one force-added beneath an ignored parent, is the
 * project's code and stays could-not-run.
 */
export function ignoredByGit(projectDir, rel) {
  if (!rel || rel === ".") return false;
  const git = (...args) => spawnSync("git", ["-C", projectDir, ...args], { encoding: "utf8", env: gitEnv(projectDir), timeout: 30_000 });
  if (!gitIgnoresDir(["-C", projectDir], rel)) return false;
  const tracked = git("ls-files", "-z", "--", `${rel}/`);
  return tracked.status === 0 && tracked.stdout === "";
}

/**
 * The sentence for directories git ignores that no check could list, or null. A line above the
 * verdict in both modes. In factory mode it is the `unread-ignored-dirs` advisory, information that
 * is dropped unless the pipeline's policy names it. A directory only the change's own ignore rules
 * ignore blocks there besides, as a grant the change added (ignoredDirGrants, lib/factory.mjs).
 */
export function ignoredDirsLine(cov) {
  const dirs = (cov?.unreadDirs || []).filter((d) => d.ignored);
  if (!dirs.length) return null;
  const listed = dirs.slice(0, 5).map((d) => `${d.dir}/, ${d.why}`).join("; ") + (dirs.length > 5 ? `, +${dirs.length - 5} more` : "");
  return (
    `${dirs.length} director${dirs.length === 1 ? "y" : "ies"} git ignores could not be listed, so no check read the files in ${dirs.length === 1 ? "it" : "them"}: ${listed}. ` +
    `Git tracks nothing there, so none of it is in the project's history; a container's bind mount looks like this.`
  );
}

/**
 * The sentence for the other skipped files -- YAML, SQL and Terraform over the limit or unreadable,
 * a link to nothing -- or null. A line above the verdict, and factory mode's `skipped-files` advisory.
 */
export function skippedFilesLine(cov) {
  const rest = (cov?.skipped || []).filter((s) => !s.code);
  if (!rest.length) return null;
  return (
    `${rest.length} file(s) of a kind the checks read were not read: ${named(rest)}. ` +
    `${CONFIG_CHECKS} read YAML, SQL and Terraform up to ${limitName(MAX_FILE_BYTES)}, so they say nothing about a file over it or one they could not open.`
  );
}

/**
 * Both sentences for both renderers, or null when everything is in a language something reads and
 * no data or configuration file was skipped. Skipped code files are not here: they are could-not-run.
 */
export function coverageLine(cov) {
  const parts = [unreadLanguagesLine(cov), skippedFilesLine(cov), literalsLine(cov), ignoredDirsLine(cov)].filter(Boolean);
  return parts.length ? parts.join(" ") : null;
}
