// The statements of an IAM trust policy, as Terraform writes them: `statement { … }` blocks of a data
// "aws_iam_policy_document", or the `Statement` of a policy written inline, as an HCL object in
// `jsonencode(…)` or as JSON in a heredoc or a string.
//
// The trust was matched as one text. A `:sub` anywhere in it that named the ServiceAccount was enough,
// so a trust whose two conditions cannot both hold passed, and so did one whose only statement is a
// Deny, and one that names the account under StringNotEquals. What decides is the statement: its
// effect, and every condition of it.

/** Where the string opened at `i` ends: the index of its closing quote. A `${…}` in it may hold strings, to a depth no policy has. */
function stringEnd(text, i, nested = 0) {
  let j = i + 1;
  while (j < text.length) {
    const c = text[j];
    if (c === "\\") j += 2;
    else if (c === '"') return j;
    else if (c === "\n") return j - 1; // unclosed: it ends at its line
    else if ((c === "$" || c === "%") && text[j + 1] === "{" && nested < 20) {
      if (text[j - 1] === c) {
        j += 2; // `$${` is a literal
        continue;
      }
      let depth = 1;
      j += 2;
      while (j < text.length && depth > 0) {
        if (text[j] === '"') j = stringEnd(text, j, nested + 1) + 1;
        else {
          if (text[j] === "{") depth++;
          else if (text[j] === "}") depth--;
          else if (text[j] === "\n") return j - 1;
          j++;
        }
      }
    } else j++;
  }
  return text.length;
}

/** Where the comment that opens at `i` ends, or -1 when none does. */
function commentEnd(text, i) {
  if (text[i] === "#" || (text[i] === "/" && text[i + 1] === "/")) {
    const eol = text.indexOf("\n", i);
    return eol < 0 ? text.length : eol;
  }
  if (text[i] !== "/" || text[i + 1] !== "*") return -1;
  const close = text.indexOf("*/", i + 2);
  return close < 0 ? text.length : close + 2;
}

const MAX_NESTED = 20;

/** Where the `${…}` or `%{…}` whose text starts at `i` ends, or -1 when it does not, or nests too deeply to read. */
function templateEnd(text, i, state, nested) {
  if (nested > MAX_NESTED) return -1;
  let depth = 1;
  let j = i;
  while (j < text.length) {
    const comment = commentEnd(text, j);
    const doc = comment < 0 ? heredoc(text, j, state, nested + 1) : null;
    if (comment >= 0) j = comment;
    else if (doc) j = doc.end;
    else if (text[j] === '"') j = stringEnd(text, j) + 1;
    else {
      if (text[j] === "{") depth++;
      else if (text[j] === "}" && --depth === 0) return j + 1;
      j++;
    }
  }
  return -1;
}

/**
 * The heredoc that opens at `i`: { from, to, end }, its lines from `from` to `to`, and `end` after its
 * marker; null when none does. The marker is the first line that is nothing else, outside a `${…}`.
 * `state` is one object for a text: an interpolation that does not close is not looked for again.
 */
function heredoc(text, i, state, nested = 0) {
  if (text[i] !== "<" || text[i + 1] !== "<") return null;
  const opener = /<<-?([\p{ID_Start}_][\p{ID_Continue}-]*)[ \t]*\r?\n/uy;
  opener.lastIndex = i;
  const m = opener.exec(text);
  if (!m) return null;
  const from = i + m[0].length;
  let line = from;
  while (line < text.length) {
    let eol = text.indexOf("\n", line);
    if (eol < 0) eol = text.length;
    if (text.slice(line, eol).trim() === m[1]) return { from, to: line, end: eol };
    // To the end of the line, past an interpolation that runs over several.
    let j = line;
    while (j < text.length && text[j] !== "\n") {
      const opens = (text[j] === "$" || text[j] === "%") && !state.broken;
      if (opens && text[j + 1] === text[j] && text[j + 2] === "{") j += 3;
      else if (opens && text[j + 1] === "{") {
        const end = templateEnd(text, j + 2, state, nested);
        if (end < 0) state.broken = true;
        j = end < 0 ? j + 2 : end;
      } else j++;
    }
    line = j + 1;
  }
  return { from, to: text.length, end: text.length };
}

/** `text` with its HCL comments blanked, each character else at the index it had. A heredoc's lines are its own. */
export function withoutHclComments(text) {
  const blank = (t) => t.replace(/[^\n]/g, " ");
  const state = { broken: false };
  let out = "";
  let i = 0;
  while (i < text.length) {
    const doc = heredoc(text, i, state);
    const c = text[i];
    let end = i + 1;
    let comment = false;
    if (doc) end = doc.end;
    else if (c === '"') end = Math.min(stringEnd(text, i) + 1, text.length);
    else if (commentEnd(text, i) >= 0) {
      end = commentEnd(text, i);
      comment = true;
    }
    if (end <= i) end = i + 1;
    out += comment ? blank(text.slice(i, end)) : text.slice(i, end);
    i = end;
  }
  return out;
}

/**
 * Tokens of HCL or JSON: { t: "str" | "word" | a character, v, from, to }, comments left out. A bracket has
 * its partner's index as `end`, or the end where it has none. A heredoc is a bracket too, "<<" to ">>", and
 * its lines are read as the policy they are: their brackets are their own, and no comment is in them outside
 * an interpolation.
 */
function tokenize(text, out = [], lo = 0, hi = text.length, state = { broken: false }, nested = 0) {
  const open = [];
  // Up to where what is read is HCL: the whole, or in a heredoc the interpolation it is in.
  let code = nested ? lo : hi;
  let i = lo;
  while (i < hi) {
    const c = text[i];
    const comment = i < code ? commentEnd(text, i) : -1;
    const doc = i < code && comment < 0 && nested <= MAX_NESTED ? heredoc(text, i, state, nested) : null;
    if (c === "\n") out.push({ t: "\n", from: i, to: ++i });
    else if (/\s/.test(c)) i++;
    else if (comment >= 0) i = comment;
    else if (doc) {
      const at = out.push({ t: "<<", v: "<<", from: i, to: doc.from }) - 1;
      tokenize(text, out, doc.from, Math.min(doc.to, hi), state, nested + 1);
      out[at].end = out.push({ t: ">>", v: ">>", from: Math.min(doc.to, hi), to: Math.min(doc.end, hi) }) - 1;
      i = doc.end;
    } else if (c === '"') {
      const end = Math.min(stringEnd(text, i), hi);
      out.push({ t: "str", v: text.slice(i + 1, end), from: i, to: end + 1 });
      i = end + 1;
    } else if (/[\w]/.test(c)) {
      let j = i + 1;
      while (j < hi && /[\w.-]/.test(text[j])) j++;
      out.push({ t: "word", v: text.slice(i, j), from: i, to: j });
      i = j;
    } else {
      if (i >= code && (c === "$" || c === "%") && text[i + 1] === "{" && text[i - 1] !== c && !state.broken) {
        code = Math.min(templateEnd(text, i + 2, state, nested), hi);
        if (code < 0) state.broken = true;
      }
      const at = out.push({ t: c, v: c, from: i, to: ++i }) - 1;
      if ("{[(".includes(c)) open.push(at);
      else if ("}])".includes(c) && open.length) out[open.pop()].end = at;
    }
  }
  for (const o of open) out[o].end = out.length;
  return out;
}

const isOpen = (k) => k !== undefined && (k.t === "<<" || ("{[(".includes(k.t) && k.t.length === 1));

/** The entries between tokens `lo` and `hi`: { name, label, block: [lo, hi] } or { name, literal, value: [lo, hi] }. */
function entries(tokens, lo, hi) {
  const out = [];
  let i = lo;
  while (i < hi) {
    const k = tokens[i];
    if (k.t === "\n" || k.t === "," || k.t === ";") {
      i++;
      continue;
    }
    let j = i + 1;
    let name = null;
    if (k.t === "word" || k.t === "str") name = k.v;
    else if (k.t === "(") j = k.end + 1; // a key given by an expression
    else {
      i = isOpen(k) ? k.end + 1 : i + 1;
      continue;
    }
    let label = null;
    while (k.t === "word" && tokens[j]?.t === "str" && j < hi) label = tokens[j++].v;
    if (k.t === "word" && tokens[j]?.t === "{" && j < hi) {
      out.push({ name, label, block: [j + 1, Math.min(tokens[j].end, hi)] });
      i = tokens[j].end + 1;
      continue;
    }
    if ((tokens[j]?.t === "=" || tokens[j]?.t === ":") && tokens[j + 1]?.t !== "=" && j < hi) {
      let v = j + 1;
      while (v < hi && tokens[v].t === "\n") v++;
      let end = v;
      while (end < hi && tokens[end].t !== "," && tokens[end].t !== "\n") end = isOpen(tokens[end]) ? tokens[end].end + 1 : end + 1;
      out.push({ name, value: [v, Math.min(end, hi)] });
      i = end;
      continue;
    }
    i = j;
  }
  return out;
}

/** The string a value is, when it is one with nothing interpolated; null otherwise. */
function literal(tokens, [lo, hi]) {
  return hi - lo === 1 && tokens[lo].t === "str" && !/[$%]\{/.test(tokens[lo].v) ? tokens[lo].v : null;
}

const WRAPPERS = new Set(["toset", "tolist", "concat", "flatten", "compact", "distinct", "sort"]);

/** The strings a value lists, and whether it holds anything else, which may be another one. */
function strings(tokens, [lo, hi]) {
  const out = { values: [], unresolved: false };
  for (let i = lo; i < hi; i++) {
    const k = tokens[i];
    if (k.t === "str") {
      if (/[$%]\{/.test(k.v)) out.unresolved = true;
      else out.values.push(k.v);
    } else if (!("[](),\n".includes(k.t) && k.t.length === 1) && !(k.t === "word" && WRAPPERS.has(k.v) && tokens[i + 1]?.t === "(")) out.unresolved = true;
  }
  return out;
}

/** The text of tokens `lo` to `hi`, its comments left out. */
const textOf = (tokens, lo, hi, text) => tokens.slice(lo, hi).map((k) => text.slice(k.from, k.to)).join(" ");

/** Who a principal's value names: { type, values, unresolved, raw }, `raw` the value as written, its brackets left out. */
function principal(tokens, type, value, text) {
  return { type, ...strings(tokens, value), raw: tokens.slice(...value).filter((k) => !"[],\n".includes(k.t)).map((k) => text.slice(k.from, k.to)).join(" ") };
}

/** One condition: what it tests (`sub`, true, false, or null when its key is not known), how, and against what. */
function condition(operator, key, list) {
  const suffix = key === null ? null : (/:([\w-]+)$/.exec(key)?.[1] ?? null);
  const about = (v) => v.startsWith("system:") || v.includes("*");
  const sub = suffix !== null ? suffix.toLowerCase() === "sub" : list.unresolved || list.values.some(about) ? null : false;
  return { operator, sub, key: suffix === null ? null : suffix.toLowerCase(), ...list };
}

/**
 * The text a block's own attribute is given, at its top level; null when it has none. `text` is the
 * block's body, or the whole of it (`resource "…" "…" { … }`).
 */
export function ownAttribute(text, name) {
  const tokens = tokenize(text);
  const first = tokens.findIndex((k) => k.t !== "\n");
  const whole = /^(?:resource|data)$/.test(tokens[first]?.v ?? "") && tokens[first].t === "word" && tokens[first + 1]?.t === "str" ? tokens.findIndex((k) => k.t === "{") : -1;
  const found = entries(tokens, whole < 0 ? 0 : whole + 1, whole < 0 ? tokens.length : tokens[whole].end).find((e) => e.name === name && e.value);
  if (!found || found.value[1] <= found.value[0]) return null;
  return text.slice(tokens[found.value[0]].from, tokens[found.value[1] - 1].to);
}

function documentStatement(tokens, [lo, hi], text, source) {
  const s = { effect: "Allow", sid: null, action: null, principals: [], principalUnread: false, conditions: [], unread: false, text };
  const conditionOf = (block) => {
    const at = (n) => entries(tokens, ...block).find((e) => e.name === n && e.value);
    const [test, variable, values] = ["test", "variable", "values"].map(at);
    const key = variable && variable.value[1] - variable.value[0] === 1 && tokens[variable.value[0]].t === "str" ? tokens[variable.value[0]].v : null;
    return condition(test ? literal(tokens, test.value) : null, key, values ? strings(tokens, values.value) : { values: [], unresolved: true });
  };
  for (const e of entries(tokens, lo, hi)) {
    if (e.name === "effect" && e.value) s.effect = literal(tokens, e.value);
    else if (e.name === "sid" && e.value) s.sid = { value: literal(tokens, e.value) };
    else if ((e.name === "actions" || e.name === "not_actions") && e.value) s.action = { not: e.name === "not_actions", ...strings(tokens, e.value) };
    else if (e.name === "principals" && e.block) {
      const at = (n) => entries(tokens, ...e.block).find((x) => x.name === n && x.value);
      const type = at("type") && literal(tokens, at("type").value);
      if (type && at("identifiers")) s.principals.push(principal(tokens, type, at("identifiers").value, source));
      else s.principalUnread = true;
    } else if (e.name === "not_principals" || (e.name === "dynamic" && /^(?:not_)?principals$/.test(e.label ?? ""))) s.principalUnread = true;
    else if (e.name === "condition" && e.block) s.conditions.push(conditionOf(e.block));
    else if (e.name === "dynamic" && e.block && e.label === "condition") {
      for (const c of entries(tokens, ...e.block)) if (c.name === "content" && c.block) s.conditions.push(conditionOf(c.block));
    }
  }
  return s;
}

function objectStatement(tokens, [lo, hi], text, source) {
  const s = { effect: "Allow", action: null, principals: [], principalUnread: false, conditions: [], unread: false, text };
  const object = ([a, b]) => (b - a >= 1 && tokens[a].t === "{" && tokens[a].end === b - 1 ? [a + 1, b - 1] : null);
  for (const e of entries(tokens, lo, hi)) {
    if (e.name === "Effect" && e.value) s.effect = literal(tokens, e.value);
    if ((e.name === "Action" || e.name === "NotAction") && e.value) s.action = { not: e.name === "NotAction", ...strings(tokens, e.value) };
    if (e.name === "NotPrincipal") s.principalUnread = true;
    if (e.name === "Principal" && e.value) {
      const named = object(e.value);
      if (named) for (const x of entries(tokens, ...named)) (x.value && x.name !== null ? s.principals.push(principal(tokens, x.name, x.value, source)) : (s.principalUnread = true));
      else if (literal(tokens, e.value) === "*") s.principals.push({ type: "*", values: ["*"], unresolved: false, raw: '"*"' });
      else s.principalUnread = true;
    }
    if (e.name !== "Condition" || !e.value) continue;
    const operators = object(e.value);
    if (!operators) {
      s.unread = true;
      continue;
    }
    for (const o of entries(tokens, ...operators)) {
      const keys = o.value && object(o.value);
      if (!keys) {
        s.unread = true;
        continue;
      }
      for (const c of entries(tokens, ...keys)) if (c.value) s.conditions.push(condition(o.name, c.name, strings(tokens, c.value)));
    }
  }
  return s;
}

/** Whether two statements may have the same sid, one that is not a literal being any; "" is none. */
const sameSid = (a, b) => Boolean(a.sid && b.sid) && a.sid.value !== "" && b.sid.value !== "" && (a.sid.value === null || b.sid.value === null || a.sid.value === b.sid.value);

/** Whether a statement of one of `documents`, the texts a document is made of, may stand in for one of another's. */
export function sharedSid(documents) {
  const before = [];
  for (const text of documents) {
    const { statements } = trustStatements(text);
    if (statements.some((s) => before.some((b) => sameSid(s, b)))) return true;
    before.push(...statements);
  }
  return false;
}

/**
 * The statements of a trust policy's text: { statements: [{ effect, sid, action, principals, principalUnread, conditions, unread, text }], unread },
 * `effect` "Allow", "Deny", or null when it is not a literal; `sid` a document statement's, { value }, its value
 * null when it is not a literal; `conditions` [{ operator, sub, key, values,
 * unresolved }]; `unread` when a statement, or a condition of one, is not written out here.
 */
export function trustStatements(text) {
  // A policy written as a string: its quotes are escaped, and it is read as what it says.
  if (/\\"Statement\\"/.test(text)) text = text.replace(/\\"/g, '"').replace(/\\n/g, "\n").replace(/"(\s*\{)/, "$1").replace(/(\}\s*)"(?=\s*$)/, "$1");
  const tokens = tokenize(text);
  const out = { statements: [], unread: false };
  // From the tokens, which leave comments out: one that names a principal or a call is not the policy.
  const span = (a, b) => textOf(tokens, a, Math.min(b, tokens.length - 1) + 1, text);
  const element = (n) => out.statements.push(objectStatement(tokens, [n + 1, Math.min(tokens[n].end, tokens.length)], span(n, tokens[n].end), text));
  for (let i = 0; i < tokens.length; i++) {
    const k = tokens[i];
    if (k.t === "word" && k.v === "statement" && tokens[i + 1]?.t === "{") {
      const n = i + 1;
      out.statements.push(documentStatement(tokens, [n + 1, Math.min(tokens[n].end, tokens.length)], span(n, tokens[n].end), text));
      i = tokens[n].end;
    } else if (k.t === "word" && k.v === "dynamic" && tokens[i + 1]?.v === "statement" && tokens[i + 2]?.t === "{") {
      const n = i + 2;
      const content = entries(tokens, n + 1, tokens[n].end).find((e) => e.name === "content" && e.block);
      if (content) out.statements.push(documentStatement(tokens, content.block, span(n, tokens[n].end), text));
      else out.unread = true;
      i = tokens[n].end;
    } else if ((k.t === "word" || k.t === "str") && k.v === "Statement" && (tokens[i + 1]?.t === "=" || tokens[i + 1]?.t === ":")) {
      let n = i + 2;
      while (tokens[n]?.t === "\n") n++;
      if (tokens[n]?.t === "{") {
        element(n);
        i = tokens[n].end;
      } else if (tokens[n]?.t === "[") {
        // A `for` over objects writes one statement for each; what differs between them is interpolated.
        for (let e = n + 1; e < tokens[n].end; e++) {
          if (tokens[e].t === "{") {
            element(e);
            e = tokens[e].end;
          } else if (tokens[e].t !== "," && tokens[e].t !== "\n" && tokens[n + 1]?.v !== "for") out.unread = true;
        }
        i = tokens[n].end;
      } else out.unread = true;
    }
  }
  return out;
}

const operatorName = (operator) => (operator === null ? null : (/^(?:For(?:All|Any)Values?:)?(\w+?)(?:IfExists)?$/.exec(operator)?.[1] ?? null));
const READ_OPERATOR = /^String(Not)?(Equals|EqualsIgnoreCase|Like)$/;

/** Whether one condition holds for `value`: true, false, or null with `why`. */
function holds(c, value, globMatch) {
  const op = READ_OPERATOR.exec(operatorName(c.operator) ?? "");
  if (!op) return { result: null, why: `under ${c.operator === null ? "an operator that is not a literal this check could read" : `${c.operator}, which this check does not read`}` };
  const same = { Equals: (v) => v === value, EqualsIgnoreCase: (v) => v.toLowerCase() === value.toLowerCase(), Like: (v) => globMatch(v, value) }[op[2]];
  const match = c.values.some(same);
  if (!match && c.unresolved) return { result: null, why: null };
  return { result: match !== Boolean(op[1]), why: null };
}

/**
 * Whether an Allow statement's conditions on the `:sub` hold for `subject`: true, false, or null with
 * `why` when one of them was not read. Every one has to hold. One that says who is not let in
 * (StringNotEquals) is not read.
 */
export function subjectAllowed(statement, subject, globMatch) {
  let result = true;
  let why = null;
  const unread = (w) => {
    if (result !== false) result = null;
    why ??= w;
  };
  if (statement.unread) unread("a condition of it is not written out where this check reads it");
  for (const c of statement.conditions) {
    if (c.sub === false) continue;
    if (c.sub === null) {
      unread("a condition's key is not a literal this check could read");
      continue;
    }
    if (/^StringNot/.test(operatorName(c.operator) ?? "")) {
      unread(`its :sub condition is under ${c.operator}, which this check does not read`);
      continue;
    }
    const h = holds(c, subject, globMatch);
    if (h.result === null) unread(h.why ? `its :sub condition is ${h.why}` : "its :sub condition holds an interpolation this check could not resolve");
    else if (!h.result) result = false;
  }
  return { result, why: result === null ? why : null };
}

const CALL = "sts:AssumeRoleWithWebIdentity";
// The audience of the token a pod is given, unless its ServiceAccount is annotated with another.
const AUDIENCE = "sts.amazonaws.com";
const calls = (action, globMatch) => action.values.some((v) => globMatch(v.toLowerCase(), CALL.toLowerCase()));

/**
 * Whether an Allow statement has a pod's shape, a Federated principal and the call a pod makes: true,
 * false, or null where one of them is a reference, or is said by what it leaves out (NotAction,
 * not_principals). An AWS or a Service principal is neither, whatever the call.
 */
export function podShape(statement, globMatch) {
  const { action, principals, principalUnread } = statement;
  const who = principals.some((p) => p.type === "Federated") ? true : principalUnread ? null : false;
  const what = action === null ? false : action.not ? null : calls(action, globMatch) ? true : action.unresolved ? null : false;
  return who === false || what === false ? false : who === null || what === null ? null : true;
}

// Providers that are never a cluster's.
const NOT_A_CLUSTER = /saml-provider\/|oidc-provider\/(?:token\.actions\.githubusercontent\.com|accounts\.google\.com|gitlab\.com|app\.terraform\.io|cognito-identity\.amazonaws\.com)|^(?:accounts\.google\.com|graph\.facebook\.com|www\.amazon\.com|cognito-identity\.amazonaws\.com)$/;

/** Whether a Deny's principals cover the pod that `allows` let in: true, false, or null when that is not known. */
function covers(statement, allows) {
  let sure = false;
  let maybe = statement.principalUnread || !statement.principals.length;
  const theirs = allows.flatMap((a) => a.principals.filter((p) => p.type === "Federated"));
  for (const p of statement.principals) {
    // Everyone: `"*"`, and an AWS `"*"`, which is the same.
    if (p.values.includes("*")) sure = true;
    else if (p.type === "Federated") {
      if (theirs.some((t) => t.raw === p.raw || p.values.some((v) => t.values.includes(v)))) sure = true;
      else if (p.unresolved || !(theirs.length && theirs.every((t) => !t.unresolved)) ) maybe ||= p.unresolved || p.values.some((v) => !NOT_A_CLUSTER.test(v));
    } else if (p.type === "*" || p.type === null) maybe = true;
  }
  return sure ? true : maybe ? null : false;
}

/**
 * Whether a Deny statement refuses `subject`, whom `allows` let in: true, false, or null where that
 * depends on what this check does not read. Its action is matched as IAM does, and any one condition
 * that does not hold rules it out, as does a principal that is not the pod's. A condition on the
 * audience can rule it out, and is not enough to say it refuses.
 */
export function denies(statement, subject, globMatch, allows) {
  const action = statement.action ?? { not: false, values: [], unresolved: true };
  const named = calls(action, globMatch);
  // NotAction: every call but the ones it names.
  if (action.not ? named : !named && !action.unresolved) return false;
  const who = covers(statement, allows);
  if (who === false) return false;
  let sure = who === true && (action.not ? !action.unresolved : named);
  if (statement.unread) sure = false;
  for (const c of statement.conditions) {
    const value = c.sub === true ? subject : c.key === "aud" ? AUDIENCE : null;
    const result = value === null ? null : holds(c, value, globMatch).result;
    if (result === false) return false;
    if (result === null || c.sub !== true) sure = false;
  }
  return sure ? true : null;
}
