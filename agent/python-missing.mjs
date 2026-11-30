// Which of a pytest run's failures are a package this project declares and this machine's Python
// does not have.
//
// The gate never installs anything, so a project whose requirements.txt lists boto3, gated on a
// python3 with no boto3, fails every test that reaches an `import boto3`. pytest reports each test
// on its own, so one missing package is not the whole run the way a Bundler failure is for Ruby: the
// tests that never import it still ran, and a test that fails for any other reason still failed.
// So the failures are read one by one, and one counts as this machine's only when
//
//   - its error is a ModuleNotFoundError or ImportError saying "No module named '<x>'", and
//   - <x> is not the project's own (a <x>.py or a <x>/ holding Python anywhere in the tree), and
//   - <x> is a package the project declares in a requirements*.txt, pyproject.toml, Pipfile or
//     setup.cfg, by its own name or through the import names below.
//
// A missing module that is none of those is named in the finding as not mapped to a declared
// package, so the reader can see why it still blocks.
import path from "path";
import { spawnSync } from "child_process";
import { tmpdir } from "os";

import { NO_BYTECODE } from "./python-bytecode.mjs";
import { inventory, treeOf, normalName, pyRequirement } from "../lib/factory-deps.mjs";
import { pythonFiles, readProjectFile } from "./python-requirements.mjs";

// Import names that differ from the distribution that provides them, as distribution names after
// PEP 503 folding. Not every one there is: a name missing here is reported as not mapped, and blocks.
export const IMPORT_DISTRIBUTIONS = {
  yaml: ["pyyaml"],
  PIL: ["pillow"],
  cv2: ["opencv-python", "opencv-python-headless", "opencv-contrib-python", "opencv-contrib-python-headless"],
  sklearn: ["scikit-learn"],
  skimage: ["scikit-image"],
  bs4: ["beautifulsoup4"],
  dateutil: ["python-dateutil"],
  jwt: ["pyjwt"],
  dotenv: ["python-dotenv"],
  attr: ["attrs"],
  Crypto: ["pycryptodome", "pycrypto"],
  Cryptodome: ["pycryptodomex"],
  OpenSSL: ["pyopenssl"],
  psycopg2: ["psycopg2", "psycopg2-binary"],
  psycopg: ["psycopg", "psycopg-binary"],
  MySQLdb: ["mysqlclient"],
  magic: ["python-magic"],
  docx: ["python-docx"],
  pptx: ["python-pptx"],
  serial: ["pyserial"],
  zmq: ["pyzmq"],
  git: ["gitpython"],
  jose: ["python-jose"],
  multipart: ["python-multipart"],
  slugify: ["python-slugify"],
  websocket: ["websocket-client"],
  ldap: ["python-ldap"],
  mpl_toolkits: ["matplotlib"],
  pkg_resources: ["setuptools"],
  telegram: ["python-telegram-bot"],
  grpc: ["grpcio"],
  kafka: ["kafka-python"],
  dns: ["dnspython"],
  nacl: ["pynacl"],
  socks: ["pysocks"],
  fitz: ["pymupdf"],
  Levenshtein: ["levenshtein", "python-levenshtein"],
  usb: ["pyusb"],
  gi: ["pygobject"],
};


// setup.cfg is not read by the dependency rule. Its [options] install_requires and tests_require,
// and every key of [options.extras_require], are lists as setuptools reads them: one requirement to a
// line, or, on a single line, separated by ";". A comma is part of a requirement
// (`requests[security,socks]>=2,<3`).
function setupCfgPackages(text, rel) {
  const values = [];
  let section = null;
  let key = null;
  for (const raw of text.split(/\r?\n/)) {
    if (/^\s*[#;]/.test(raw)) continue;
    const line = raw.replace(/\s+#.*$/, "");
    const head = /^\[([^\]]+)\]\s*$/.exec(line);
    if (head) {
      section = head[1].trim();
      key = null;
      continue;
    }
    const kv = /^([A-Za-z0-9_.-]+)\s*[=:]\s*(.*)$/.exec(line);
    const wanted = (k) => (section === "options" && (k === "install_requires" || k === "tests_require")) || section === "options.extras_require";
    if (kv) {
      key = wanted(kv[1]) ? kv[1] : null;
      if (key) values.push([kv[2].trim()]);
    } else if (key && /^\s+\S/.test(line)) values.at(-1).push(line.trim());
  }
  const out = [];
  for (const lines of values) {
    for (const item of lines.length > 1 ? lines : lines[0].split(";")) {
      // `file: requirements.txt` names a file, which is read where it is.
      const r = item.trim() && !/^(?:file|attr):/.test(item.trim()) ? pyRequirement(item.trim(), rel) : null;
      if (r?.name) out.push(r.name);
    }
  }
  return out;
}

/**
 * The packages this project declares, as PEP 503 names to the manifests that declare them, and the
 * module names it provides itself.
 */
export function declaredPythonPackages(projectDir) {
  const { manifests, own } = pythonFiles(projectDir);
  const read = (rel) => readProjectFile(projectDir, rel);
  const declared = new Map();
  const add = (name, manifest) => {
    const key = normalName("PyPI", name);
    if (!declared.has(key)) declared.set(key, new Set());
    declared.get(key).add(manifest);
  };
  const inv = inventory(treeOf(manifests.filter((m) => !m.endsWith("setup.cfg")), read));
  for (const d of inv.decl) if (d.eco === "PyPI" && d.name) add(d.name, d.manifest);
  for (const rel of manifests.filter((m) => path.posix.basename(m) === "setup.cfg")) {
    const text = read(rel);
    if (typeof text === "string") for (const n of setupCfgPackages(text, rel)) add(n, rel);
  }
  return { declared, own };
}

// The whole of an error, not a part of one: an assertion's message can hold these words
// (`AssertionError: ModuleNotFoundError: No module named 'boto3'`). What may follow is what Python
// itself adds for a dotted name.
const NO_MODULE = /^(?:ModuleNotFoundError|ImportError): No module named '([\w.]+)'(?:; '[\w.]+' is not a package)?\s*$/;

/**
 * Where a summary line's id can end: [{ id, message }], each a " - " outside the id or the end of the
 * line. A parametrized id's brackets hold any text, a " - " and a "]" included, so an id that has
 * opened a bracket ends only at a "]", and a line can be read more than one way.
 */
function splits(text, kind) {
  const out = [];
  const name = Math.max(text.indexOf("::"), 0);
  // A collection error's id is a file, with no "::"; one further on is the message's.
  const first = kind === "ERROR" ? text.indexOf(" - ") : -1;
  if (first >= 0 && first < name) out.push({ id: text.slice(0, first), message: text.slice(first + 3) });
  for (let at = text.indexOf(" - ", name); at >= 0; at = text.indexOf(" - ", at + 1)) {
    const id = text.slice(0, at);
    if (!id.slice(name).includes("[")) return [...out, { id, message: text.slice(at + 3) }];
    if (id.endsWith("]")) out.push({ id, message: text.slice(at + 3) });
  }
  return out.length ? out : [{ id: text, message: "" }];
}

/**
 * The error a collection section ends with: the first of the last run of "E " lines, before anything
 * the module printed. An assertion's message can hold a line of any text, and an error raised while
 * handling another is the last of them.
 */
function collectionError(section) {
  const lines = section.split(/^-+ Captured /m)[0].split("\n");
  let last = null;
  lines.forEach((l, i) => {
    if (/^E\s/.test(l) && !/^E\s/.test(lines[i - 1] ?? "")) last = l;
  });
  return last === null ? "" : last.replace(/^E\s+/, "");
}

/**
 * pytest's short summary (`-rfE`): each FAILED or ERROR line, with the module it could not import
 * when that is its error. A collection error's line carries no message, so it is looked up in that
 * file's "ERROR collecting" section.
 */
export function pytestSummary(output) {
  const text = output.replace(/\u001B\[[0-9;]*[A-Za-z]/g, "");
  const lines = [];
  const summary = text.lastIndexOf("short test summary info");
  // The errors pytest counted, from its last line ("2 failed, 1 passed, 1 error in 0.06s"), so the
  // ERROR lines read can be held to them.
  const tail = [...text.matchAll(/^[^\n]*\b\d+ (?:failed|passed|errors?|skipped)\b[^\n]*$/gm)].pop()?.[0] ?? "";
  const errors = Number(/(\d+) errors?\b/.exec(tail)?.[1] ?? 0);
  if (summary < 0) return { lines, errors, interrupted: /Interrupted: \d+ errors? during collection/.test(text) };
  for (const m of text.slice(summary).matchAll(/^(FAILED|ERROR) (.+)$/gm)) {
    let module = null;
    // Read one way only: a line whose id could end in two places is not taken for a missing package.
    const ways = splits(m[2], m[1]);
    const [{ id, message }] = ways;
    const own = ways.length === 1 && NO_MODULE.exec(message);
    if (own) module = own[1];
    else if (!message && m[1] === "ERROR") {
      const at = text.search(new RegExp(`^_+ ERROR collecting ${id.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")} _+$`, "m"));
      if (at >= 0) {
        const eol = text.indexOf("\n", at);
        const rest = eol < 0 ? "" : text.slice(eol + 1);
        const next = rest.search(/^_{3,} |^=+ short test summary info/m);
        const section = next >= 0 ? rest.slice(0, next) : rest;
        const e = NO_MODULE.exec(collectionError(section));
        if (e) module = e[1];
      }
    }
    lines.push({ kind: m[1], id, module });
  }
  return { lines, errors, interrupted: /Interrupted: \d+ errors? during collection/.test(text) };
}

/**
 * Whether this machine's python3 can find the top-level package `name`, asked of it from outside the
 * project, so the project's own modules are not found. null when it cannot say. Nothing is imported:
 * find_spec of a top-level name reads no code of the package.
 */
export function topLevelFound(name) {
  // "Not found" has an exit code of its own: python exits 1 for an error in the lookup, which is no
  // answer, and must not count the module as missing.
  const r = spawnSync("python3", ["-c", "import importlib.util, sys; sys.exit(0 if importlib.util.find_spec(sys.argv[1]) else 3)", name], {
    cwd: tmpdir(),
    encoding: "utf8",
    timeout: 20_000,
    env: { ...process.env, ...NO_BYTECODE },
  });
  return r.status === 0 ? true : r.status === 3 ? false : null;
}

/** The manifests that declare the package `module` is imported as, or null. */
function declaringManifests(module, declared) {
  const top = module.split(".")[0];
  // Own properties only: the name comes from the project's pytest output, and `constructor` is a
  // property of every object.
  const keys = [normalName("PyPI", top), ...(Object.hasOwn(IMPORT_DISTRIBUTIONS, top) ? IMPORT_DISTRIBUTIONS[top] : [])];
  const found = keys.filter((k) => declared.has(k));
  if (!found.length) return null;
  return { packages: found, manifests: [...new Set(found.flatMap((k) => [...declared.get(k)]))].sort() };
}

/** How the packages a manifest declares are installed. */
export function installStep(manifest) {
  const base = path.posix.basename(manifest);
  const dir = path.posix.dirname(manifest);
  const at = dir === "." ? "." : dir;
  if (base === "Pipfile") return `\`pipenv install --dev\`${dir === "." ? "" : ` in ${dir}`}`;
  if (base === "pyproject.toml" || base === "setup.cfg") return `\`python3 -m pip install -e ${at}\` (with the extras or groups the tests need)`;
  return `\`python3 -m pip install -r ${manifest}\``;
}

/**
 * The run's FAILED and ERROR lines, each marked `missing` when it is a declared package this Python
 * does not have, with `unmapped` the modules that were missing and are no declared package, and
 * `installed` those whose top-level package this python3 finds, or could not be asked about.
 */
export function pytestMissingPackages(output, projectDir, { isFound = topLevelFound } = {}) {
  const { lines, errors, interrupted } = pytestSummary(output);
  if (!lines.some((l) => l.module)) return { lines, errors, interrupted, missing: [], unmapped: [], installed: [] };
  const { declared, own } = declaredPythonPackages(projectDir);
  const unmapped = new Set();
  const installed = new Set();
  const found = new Map();
  for (const l of lines) {
    if (!l.module) continue;
    const top = l.module.split(".")[0];
    if (own.has(top)) {
      l.ownModule = true;
      continue;
    }
    const d = declaringManifests(l.module, declared);
    // Counted only when this python3 does not find the top-level package. A dotted name whose package
    // is found is a wrong import in the project (`numpy.nonexistent`), and an undotted one that is
    // found is not missing, whatever the failure says. (A namespace package such as `google` can be
    // found while one of its distributions is not; that one blocks.)
    if (d || l.module.includes(".")) {
      if (!found.has(top)) found.set(top, isFound(top));
      if (found.get(top) !== false) {
        installed.add(l.module);
        continue;
      }
    }
    if (d) Object.assign(l, { missing: true, packages: d.packages, manifests: d.manifests });
    else unmapped.add(top);
  }
  return { lines, errors, interrupted, missing: lines.filter((l) => l.missing), unmapped: [...unmapped].sort(), installed: [...installed].sort() };
}
