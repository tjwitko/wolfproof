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

/** Tokens of HCL or JSON: { t: "str" | "word" | a character, v, from, to }, comments left out. */
function tokenize(text) {
  const out = [];
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    if (c === "\n") out.push({ t: "\n", from: i, to: ++i });
    else if (/\s/.test(c)) i++;
    else if (c === "#" || (c === "/" && text[i + 1] === "/")) {
      const eol = text.indexOf("\n", i);
      i = eol < 0 ? text.length : eol;
    } else if (c === "/" && text[i + 1] === "*") {
      const close = text.indexOf("*/", i + 2);
      i = close < 0 ? text.length : close + 2;
    } else if (c === "<" && /^<<-?\s*\w+/.test(text.slice(i, i + 80))) {
      // A heredoc's own lines are read as the policy they are.
      i += /^<<-?\s*\w+/.exec(text.slice(i, i + 80))[0].length;
    } else if (c === '"') {
      const end = stringEnd(text, i);
      out.push({ t: "str", v: text.slice(i + 1, end), from: i, to: end + 1 });
      i = end + 1;
    } else if (/[\w]/.test(c)) {
      let j = i + 1;
      while (j < text.length && /[\w.-]/.test(text[j])) j++;
      out.push({ t: "word", v: text.slice(i, j), from: i, to: j });
      i = j;
    } else out.push({ t: c, v: c, from: i, to: ++i });
  }
  // Each bracket's partner, or the end where it has none.
  const open = [];
  out.forEach((k, n) => {
    if ("{[(".includes(k.t)) open.push(n);
    else if ("}])".includes(k.t) && open.length) {
      const o = open.pop();
      out[o].end = n;
    }
  });
  for (const o of open) out[o].end = out.length;
  return out;
}

const isOpen = (k) => k !== undefined && "{[(".includes(k.t) && k.t.length === 1;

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

/** One condition: what it tests (`sub`, true, false, or null when its key is not known), how, and against what. */
function condition(operator, key, list) {
  const suffix = key === null ? null : (/:([\w-]+)$/.exec(key)?.[1] ?? null);
  const about = (v) => v.startsWith("system:") || v.includes("*");
  const sub = suffix !== null ? suffix.toLowerCase() === "sub" : list.unresolved || list.values.some(about) ? null : false;
  return { operator, sub, ...list };
}

function documentStatement(tokens, [lo, hi], text) {
  const s = { effect: "Allow", conditions: [], unread: false, text };
  const conditionOf = (block) => {
    const at = (n) => entries(tokens, ...block).find((e) => e.name === n && e.value);
    const [test, variable, values] = ["test", "variable", "values"].map(at);
    const key = variable && variable.value[1] - variable.value[0] === 1 && tokens[variable.value[0]].t === "str" ? tokens[variable.value[0]].v : null;
    return condition(test ? literal(tokens, test.value) : null, key, values ? strings(tokens, values.value) : { values: [], unresolved: true });
  };
  for (const e of entries(tokens, lo, hi)) {
    if (e.name === "effect" && e.value) s.effect = literal(tokens, e.value);
    else if (e.name === "condition" && e.block) s.conditions.push(conditionOf(e.block));
    else if (e.name === "dynamic" && e.block && e.label === "condition") {
      for (const c of entries(tokens, ...e.block)) if (c.name === "content" && c.block) s.conditions.push(conditionOf(c.block));
    }
  }
  return s;
}

function objectStatement(tokens, [lo, hi], text) {
  const s = { effect: "Allow", conditions: [], unread: false, text };
  const object = ([a, b]) => (b - a >= 1 && tokens[a].t === "{" && tokens[a].end === b - 1 ? [a + 1, b - 1] : null);
  for (const e of entries(tokens, lo, hi)) {
    if (e.name === "Effect" && e.value) s.effect = literal(tokens, e.value);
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

/**
 * The statements of a trust policy's text: { statements: [{ effect, conditions, unread, text }], unread },
 * `effect` "Allow", "Deny", or null when it is not a literal; `conditions` [{ operator, sub, values,
 * unresolved }]; `unread` when a statement, or a condition of one, is not written out here.
 */
export function trustStatements(text) {
  // A policy written as a string: its quotes are escaped, and it is read as what it says.
  if (/\\"Statement\\"/.test(text)) text = text.replace(/\\"/g, '"').replace(/\\n/g, "\n").replace(/"(\s*\{)/, "$1").replace(/(\}\s*)"(?=\s*$)/, "$1");
  const tokens = tokenize(text);
  const out = { statements: [], unread: false };
  const span = (a, b) => text.slice(tokens[a].from, tokens[Math.min(b, tokens.length - 1)].to);
  const element = (n) => out.statements.push(objectStatement(tokens, [n + 1, Math.min(tokens[n].end, tokens.length)], span(n, tokens[n].end)));
  for (let i = 0; i < tokens.length; i++) {
    const k = tokens[i];
    if (k.t === "word" && k.v === "statement" && tokens[i + 1]?.t === "{") {
      const n = i + 1;
      out.statements.push(documentStatement(tokens, [n + 1, Math.min(tokens[n].end, tokens.length)], span(n, tokens[n].end)));
      i = tokens[n].end;
    } else if (k.t === "word" && k.v === "dynamic" && tokens[i + 1]?.v === "statement" && tokens[i + 2]?.t === "{") {
      const n = i + 2;
      const content = entries(tokens, n + 1, tokens[n].end).find((e) => e.name === "content" && e.block);
      if (content) out.statements.push(documentStatement(tokens, content.block, span(n, tokens[n].end)));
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

/**
 * Whether a statement's conditions on the `:sub` hold for `subject`: true, false, or null with `why`
 * when one of them was not read. Every one has to hold. With `negated`, StringNotEquals and
 * StringNotLike are read too, for what a Deny refuses; in an Allow they say who is let in by saying who
 * is not, and are not read.
 */
export function subjectAllowed(statement, subject, globMatch, { negated = false } = {}) {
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
    const op = operatorName(c.operator);
    const not = /^StringNot(?:Equals|Like)$/.test(op ?? "");
    const base = not ? op.replace("Not", "") : op;
    if (!["StringEquals", "StringEqualsIgnoreCase", "StringLike"].includes(base) || (not && !negated)) {
      unread(`its :sub condition is under ${c.operator === null ? "an operator that is not a literal this check could read" : `${c.operator}, which this check does not read`}`);
      continue;
    }
    const match = c.values.some((v) => (base === "StringLike" ? globMatch(v, subject) : v === subject));
    const held = match ? true : c.unresolved ? null : false;
    if (held === null) unread("its :sub condition holds an interpolation this check could not resolve");
    else if (held === not) result = false;
  }
  return { result, why: result === null ? why : null };
}
