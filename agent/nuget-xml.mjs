// An MSBuild file's XML, read once from front to back, and what is in it that a NuGet restore depends
// on: the items, properties and imports, each with whether a condition is over it. Nothing is run.

const ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };
const decode = (t) =>
  t.includes("&")
    ? t.replace(/&(?:#(\d+)|#x([0-9a-f]+)|(\w{2,4}));/gi, (all, d, x, n) => {
        const code = d ? Number(d) : x ? parseInt(x, 16) : null;
        return code !== null ? (code <= 0x10ffff ? String.fromCodePoint(code) : all) : (ENTITIES[n] ?? all);
      })
    : t;

const SPACE = /\s/;

/** The attributes of a tag's body after its name: a name in lower case to its value. */
function attributes(body, from) {
  const attrs = new Map();
  let i = from;
  while (i < body.length) {
    while (i < body.length && (SPACE.test(body[i]) || body[i] === "/")) i++;
    const start = i;
    while (i < body.length && body[i] !== "=" && !SPACE.test(body[i])) i++;
    const name = body.slice(start, i).toLowerCase();
    while (i < body.length && SPACE.test(body[i])) i++;
    if (body[i] !== "=") continue;
    i++;
    while (i < body.length && SPACE.test(body[i])) i++;
    const quote = body[i];
    if (quote !== '"' && quote !== "'") continue;
    const end = body.indexOf(quote, i + 1);
    if (end < 0) break;
    if (name) attrs.set(name, decode(body.slice(i + 1, end)));
    i = end + 1;
  }
  return attrs;
}

/**
 * The elements of an XML text: { root, error }, each element { name, attrs, children, text }, its
 * name and its attributes' in lower case, as MSBuild reads them.
 */
export function parseXml(text) {
  const root = { name: "", attrs: new Map(), children: [], text: "" };
  const open = [root];
  let i = 0;
  const top = () => open[open.length - 1];
  while (i < text.length) {
    const lt = text.indexOf("<", i);
    if (lt < 0) {
      top().text += decode(text.slice(i));
      break;
    }
    if (lt > i) top().text += decode(text.slice(i, lt));
    if (text.startsWith("<!--", lt)) {
      const end = text.indexOf("-->", lt + 4);
      if (end < 0) return { root, error: "a comment in it is not closed" };
      i = end + 3;
    } else if (text.startsWith("<![CDATA[", lt)) {
      const end = text.indexOf("]]>", lt + 9);
      if (end < 0) return { root, error: "a CDATA section in it is not closed" };
      top().text += text.slice(lt + 9, end);
      i = end + 3;
    } else if (text[lt + 1] === "?") {
      const end = text.indexOf("?>", lt + 2);
      if (end < 0) return { root, error: "a processing instruction in it is not closed" };
      i = end + 2;
    } else if (text[lt + 1] === "!") {
      // Its entities may hold anything, and this does not read them.
      return { root, error: "it has a DOCTYPE, which this check does not read" };
    } else {
      // To the ">" outside its quotes.
      let end = lt + 1;
      let quote = null;
      for (; end < text.length; end++) {
        const c = text[end];
        if (quote) quote = c === quote ? null : quote;
        else if (c === '"' || c === "'") quote = c;
        else if (c === ">") break;
      }
      if (end >= text.length) return { root, error: "a tag in it is not closed" };
      const body = text.slice(lt + 1, end);
      i = end + 1;
      if (body[0] === "/") {
        const name = body.slice(1).trim().toLowerCase().replace(/^.*:/, "");
        if (open.length < 2 || top().name !== name) return { root, error: `its </${name.slice(0, 40)}> closes nothing` };
        open.pop();
        continue;
      }
      const written = /^[^\s/]+/.exec(body)?.[0] ?? "";
      const el = { name: written.toLowerCase().replace(/^.*:/, ""), attrs: attributes(body, written.length), children: [], text: "" };
      top().children.push(el);
      if (!body.endsWith("/")) open.push(el);
      if (open.length > 200) return { root, error: "it nests too deeply to read" };
    }
  }
  return open.length > 1 ? { root, error: `its <${top().name.slice(0, 40)}> is not closed` } : { root, error: null };
}

const never = (el) => /^\s*'?false'?\s*$/i.test(el.attrs.get("condition") ?? "");

/** Whether an element's condition is that the property it sets, `name`, has no value yet: `'$(V)' == ''`. */
function onlyWhenEmpty(el, name) {
  const c = (el.attrs.get("condition") ?? "").replace(/\s+/g, "").toLowerCase();
  return [`'$(${name})'==''`, `$(${name})==''`, `''=='$(${name})'`].includes(c);
}

/** A field's values: the attribute's, and each child's of that name. */
function values(el, name) {
  const out = el.attrs.has(name) ? [{ text: el.attrs.get(name).trim(), conditional: false }] : [];
  for (const c of el.children) if (c.name === name && !never(c)) out.push({ text: c.text.trim(), conditional: c.attrs.has("condition") });
  return out;
}

const KINDS = new Set(["packagereference", "globalpackagereference", "packageversion"]);

// What a task sets, which is not known before it runs: it resolves to nothing.
export const TASK_OUTPUT = "$([output])";

/**
 * What a file's elements say, in their order, `seq` the place of each that is evaluated in it:
 * { props: [{ name, value, conditional, isDefault, sure, late, seq }], items: [{ kind, include, update,
 * remove, versions, overrides, assets, conditional }], projects: its ProjectReferences [{ include, remove,
 * output, assets, conditional }], defaults: an ItemDefinitionGroup's versions for a reference,
 * imports: [{ project, conditional, seq }], outputs: [{ item } or { property }], reads: the names of the
 * properties read anywhere in it, sdk: the project's, count }. `assets` and `output` are a reference's
 * PrivateAssets and ReferenceOutputAssembly.
 * A property is `sure` where it is set whatever happens, or by its default where it is not, and `late` in a
 * Target. What is in a Target is conditional: it is set when the target runs, if it does. `at` rewrites each
 * text as read, for what a file's own place in the tree stands for.
 */
export function digest(root, at = (t) => t) {
  const out = { props: [], items: [], projects: [], defaults: [], imports: [], outputs: [], reads: new Set(), sdk: "" };
  let seq = 0;
  const reading = (text) => {
    for (const m of text.includes("$(") ? text.matchAll(/\$\(\s*([A-Za-z_][\w-]*)/g) : []) out.reads.add(m[1].toLowerCase());
  };
  const vals = (el, name) => values(el, name).map((v) => ({ ...v, text: at(v.text) }));
  const own = (el, name) => !el.attrs.has("condition") || onlyWhenEmpty(el, name);
  const go = (el, over, target) => {
    for (const c of el.children) {
      if (never(c)) continue;
      const conditional = over || c.attrs.has("condition") || c.name === "when" || c.name === "otherwise" || c.name === "target";
      if (c.name === "propertygroup") {
        for (const p of c.children) {
          if (never(p)) continue;
          out.props.push({ name: p.name, value: at(p.text.trim()), conditional: conditional || p.attrs.has("condition"), isDefault: onlyWhenEmpty(p, p.name) || onlyWhenEmpty(c, p.name), sure: !over && own(c, p.name) && own(p, p.name), late: target, seq: seq++ });
        }
      } else if (c.name === "itemgroup") {
        for (const it of c.children) {
          if (never(it)) continue;
          const attr = (n) => (it.attrs.has(n) ? at(it.attrs.get(n)) : null);
          if (it.name === "projectreference") out.projects.push({ include: attr("include"), remove: attr("remove"), output: vals(it, "referenceoutputassembly"), assets: vals(it, "privateassets"), conditional: conditional || it.attrs.has("condition") });
          if (!KINDS.has(it.name)) continue;
          out.items.push({ kind: it.name, include: attr("include"), update: attr("update"), remove: attr("remove"), versions: vals(it, "version"), overrides: vals(it, "versionoverride"), assets: vals(it, "privateassets"), conditional: conditional || it.attrs.has("condition") });
        }
      } else if (c.name === "itemdefinitiongroup") {
        for (const it of c.children) if (it.name === "packagereference" && !never(it)) out.defaults.push(...vals(it, "version"), ...vals(it, "versionoverride"));
      } else if (c.name === "import") {
        // One with an Sdk is the SDK's own file.
        if (c.attrs.has("sdk")) out.sdk += `;${c.attrs.get("sdk").toLowerCase()}`;
        else if (c.attrs.has("project")) out.imports.push({ project: at(c.attrs.get("project")), conditional, seq: seq++ });
      } else if (c.name === "output" && target) {
        if (c.attrs.has("itemname")) out.outputs.push({ item: at(c.attrs.get("itemname").trim()) });
        const p = c.attrs.has("propertyname") ? at(c.attrs.get("propertyname").trim()) : "";
        if (p.includes("$(")) out.outputs.push({ property: p });
        else if (p) out.props.push({ name: p.toLowerCase(), value: TASK_OUTPUT, conditional: true, isDefault: false, sure: false, late: true, seq: seq++ });
      } else {
        const sdk = c.attrs.get(c.name === "project" ? "sdk" : c.name === "sdk" ? "name" : "");
        if (sdk) out.sdk += `;${sdk.toLowerCase()}`;
        go(c, conditional, target || c.name === "target");
      }
    }
  };
  go(root, false, false);
  const all = (el) => {
    for (const t of el.attrs?.values() ?? []) reading(t);
    reading(el.text ?? "");
    for (const c of el.children) all(c);
  };
  all(root);
  return { ...out, count: seq };
}

/** Every `<package>` of a packages.config: [{ id, version }]. */
export function configPackages(root) {
  const out = [];
  const go = (el) => {
    for (const c of el.children) {
      if (c.name === "package" && c.attrs.get("id")?.trim()) out.push({ id: c.attrs.get("id").trim(), version: c.attrs.get("version")?.trim() ?? null });
      go(c);
    }
  };
  go(root);
  return out;
}
