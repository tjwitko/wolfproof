// The fix for a blocking SAST finding, in the language it was found in. A finding told to "use a
// parameterised query" still has to find out what that looks like in its own driver; this names it.
//
// Each example is a line from the rules' own samples (agent/sast-samples), the line under an `ok:`
// annotation for that rule. semgrep's test of the rules holds that the rule does not flag that line,
// and agent/sast-fixes.test.mjs holds each example to its sample: advice the rule would flag again
// sends the reader in a circle. Text only: nothing here changes what blocks.
import path from "path";

export const LANGUAGE_NAME = {
  python: "Python",
  javascript: "JavaScript/TypeScript",
  go: "Go",
  java: "Java",
  kotlin: "Kotlin",
  csharp: "C#",
  php: "PHP",
  ruby: "Ruby",
  rust: "Rust",
  c: "C/C++",
};

// category -> the rule ID's suffix after `<language>-`.
export const RULE_SUFFIX = {
  "SQL injection": "sql-injection",
  "command injection": "command-injection",
  "path traversal": "path-traversal",
  SSRF: "ssrf",
};

// The SSRF examples fix the host, and the value still picks the path and query on it: `../admin` or
// `x?y=` in an ID reaches another endpoint. Encoding stops `/`, `?` and `#` but not a bare `..`,
// so the allow-list comes first and encoding is named only where the standard library has it.
function ssrfNote(encode) {
  const encoding = encode ? `; encoding it with \`${encode}\` stops \`/\`, \`?\` and \`#\` but not a bare \`..\`` : "";
  return `with the host fixed, and the value checked against an allow-list (digits only, for an ID) so it cannot choose another path or query on that host${encoding}`;
}

// category -> language -> { example, note? }. A language left out gets the category's general remedy
// alone, which is said either way.
export const SAST_FIXES = {
  "SQL injection": {
    python: { example: 'db.execute("SELECT * FROM users WHERE name = ?", (name,))' },
    javascript: { example: 'pool.query("SELECT * FROM users WHERE name = $1", [req.query.n])' },
    go: { example: 'db.Query("SELECT * FROM users WHERE name = $1", name)' },
    java: { example: 'jdbc.queryForList("SELECT * FROM users WHERE name = ?", name)', note: "or a `PreparedStatement` with `setString`" },
    kotlin: { example: 'jdbc.queryForList("SELECT * FROM users WHERE name = ?", name)' },
    csharp: {
      example: 'FromSqlInterpolated($"SELECT * FROM orders WHERE status = {status}")',
      note: "or a `SqlCommand` with `@name` in the text and the value in its `Parameters`",
    },
    php: { example: "DB::select('SELECT * FROM orders WHERE status = ?', [$request->input('status')])", note: "or PDO's `prepare` and `execute([...])`" },
    ruby: { example: 'User.where("name = ?", params[:name])' },
    rust: { example: 'sqlx::query("SELECT * FROM users WHERE name = $1").bind(name)' },
    c: { example: 'sqlite3_prepare_v2(db, "SELECT * FROM users WHERE name = ?", -1, &st, NULL)', note: "then `sqlite3_bind_text`" },
  },
  "command injection": {
    python: { example: 'subprocess.run(["ping", "-c1", host], capture_output=True)', note: "without `shell=True`" },
    javascript: { example: 'execFile("ping", ["-c1", req.query.host]' },
    go: { example: 'exec.Command("ping", "-c1", host)', note: 'not `exec.Command("sh", "-c", ...)`' },
    java: { example: 'Runtime.getRuntime().exec(new String[]{"ping", "-c1", host})' },
    kotlin: { example: 'Runtime.getRuntime().exec(arrayOf("ping", "-c1", host))' },
    csharp: { example: 'Process.Start("ping", host)' },
    php: { example: "proc_open(['ping', '-c1', $_GET['host']], [], $pipes)" },
    ruby: { example: 'system("ping", "-c1", params[:host])' },
    rust: { example: 'Command::new("ping").arg("-c1").arg(host)' },
  },
  "path traversal": {
    python: { example: 'send_from_directory("/srv/uploads", request.args["file"])' },
    javascript: { example: 'path.join("/srv/data", path.basename(req.params.name))' },
    go: { example: 'filepath.Join("/srv/data", filepath.Base(r.FormValue("name")))' },
    java: { example: 'Paths.get("/srv/uploads", FilenameUtils.getName(file))' },
    kotlin: { example: 'File("/srv/files", File(name).name)' },
    csharp: { example: 'Path.Combine("/srv/uploads", Path.GetFileName(file))' },
    php: { example: "readfile('/srv/files/' . basename($_GET['name']))" },
    ruby: { example: 'File.join("/srv/uploads", File.basename(params[:file]))' },
    rust: { example: 'std::path::Path::new("/srv/uploads").join(name)', note: "where `name` is the request value's `file_name()`" },
  },
  SSRF: {
    python: { example: 'requests.get(f"https://api.example.com/users/{uid}")', note: ssrfNote("urllib.parse.quote(uid, safe=\"\")") },
    javascript: { example: "fetch(`https://api.example.com/users/${req.query.id}`)", note: ssrfNote("encodeURIComponent") },
    go: { example: 'http.Get(fmt.Sprintf("https://api.example.com/users/%s", r.URL.Query().Get("id")))', note: ssrfNote("url.PathEscape") },
    java: { example: 'new java.net.URL("https://api.example.com/users/" + id)', note: ssrfNote() },
    kotlin: { example: 'URL("https://api.example.com/users/$id")', note: ssrfNote() },
    csharp: { example: 'http.GetStringAsync($"https://api.example.com/users/{id}")', note: ssrfNote("Uri.EscapeDataString") },
    php: { example: 'Http::get("https://api.example.com/users/{$id}")', note: ssrfNote("rawurlencode") },
    ruby: { example: 'Net::HTTP.get(URI("https://api.example.com/users/#{params[:id]}"))', note: ssrfNote("ERB::Util.url_encode") },
    rust: { example: 'reqwest::get(format!("https://api.example.com/users/{}", id))', note: ssrfNote() },
  },
};

// A file's language, by its extension, as the rule files divide them.
const LANGUAGE_OF_EXT = {
  ".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript", ".ts": "javascript", ".tsx": "javascript",
  ".go": "go", ".java": "java", ".kt": "kotlin", ".cs": "csharp", ".php": "php", ".rb": "ruby", ".rs": "rust",
  ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".cxx": "c", ".hpp": "c", ".hh": "c",
};

/** The language of a file the injection rules read, or null. */
export function languageOfFile(file) {
  return LANGUAGE_OF_EXT[path.extname(String(file))] || null;
}

/** The language a rule ID belongs to: `python-sql-injection--via-helper` is python's. */
export function ruleLanguage(rule) {
  const lang = String(rule || "").split("-")[0];
  return LANGUAGE_NAME[lang] ? lang : null;
}

/**
 * One sentence per language the category was found in, in the order first found, or "" when none of
 * them has an example. `rules` are the IDs of the findings in the category.
 */
export function sastFixLine(category, rules) {
  const fixes = SAST_FIXES[category];
  if (!fixes) return "";
  const langs = [...new Set(rules.map(ruleLanguage).filter((l) => l && fixes[l]))];
  return langs
    .map((l) => `In ${LANGUAGE_NAME[l]}: \`${fixes[l].example}\`${fixes[l].note ? `, ${fixes[l].note}` : ""}.`)
    .join(" ");
}
