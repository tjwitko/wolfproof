import { test } from "node:test";
import assert from "node:assert/strict";
import { givenTo, namesOf, withoutComments, wordsOf } from "./given-to.mjs";
import { leftAt } from "./sast-unread.mjs";

// [source, value, name]: `other` reaches `value` in the source, by way of `name`. Each is one that semgrep
// follows, so the answer may not be that nothing else is given to it. Without a value it is the name itself.
const GIVES = {
  javascript: [
    ["cmd.#x = other;"],
    ["cmd.a.#x = other;"],
    ["cmd.#x.y = other;"],
    ["cmd.#x[0] = other;"],
    ["cmd = other;"],
    ["cmd.x = other; exec(cmd.x);", "cmd.x"],
    ["cmd.x = other;"],
    ["cmd[0] = other; exec(cmd[0]);", "cmd[0]"],
    ["cmd[\"a\"] = other;"],
    ["cmd = 'a'\n + other;"],
    ["cmd /* c */ = other;"],
    ["[cmd] = other;"],
    ["[[cmd]] = other;"],
    ["({ a: { b: cmd } } = other);"],
    ["for (cmd of other) { exec(cmd); }"],
    ["for (const c of other) { exec(c); }", "c", "c"],
    ["for (cmd in other) { exec(cmd); }"],
    ["const r = /[\"']/; cmd = other; const s = /[\"']/;"],
    ["cmd += other;"],
    ["cmd ??= other;"],
    ["cmd = x\n ? 'a'\n : other;"],
    ["cmd.a.b = other; exec(cmd.a.b);", "cmd.a.b"],
    ["cmd.a.b = other; exec(cmd.a);", "cmd.a"],
    ["x && (cmd = other);"],
    ["x = 1, cmd = other;"],
    ["cmd = `a ${other}`;"],
    ["cmd // it's\n = other;"],
    ["cmd = other || 'x';"],
    ["cmd = g(other);"],
    ["({ a: cmd = 1 } = other);"],
    ["[cmd = 1] = other;"],
    ["[cmd.x, y] = other; exec(cmd.x);", "cmd.x"],
    ["(cmd) = other;"],
    ["(cmd).x = other; exec(cmd.x);", "cmd.x"],
    ["x = cmd = other;"],
    ["[cmd, other] = [other, cmd];"],
    ["var cmd = other;"],
    ["var a = 1, cmd = other, b;"],
    ["cmd = x\n || other;"],
    ["cmd = x\n(other);"],
    ["cmd = x\n`${other}`;"],
    ["cmd = (x,\n other);"],
    ["x = other; cmd = x;"],
    ["if (x) cmd = other;"],
    ["if ((cmd = other)) { exec(cmd); }"],
    ["while (cmd = other.shift()) { exec(cmd); }"],
    ["let m; while ((m = other.next())) { exec(m); }", "m", "m"],
    ["switch (x) { case 1: cmd = other; }"],
    ["cmd = String.raw`${other}`;"],
    ["cmd = x.replace(/'/g, '') + other + 'a';"],
    ["exec(cmd.replace(/'/g, '') + other + 'a');", "cmd.replace(/'/g, '') + other + 'a'"],
    ["exec(cmd.replace(/\"/g, '') + other + \"a\");", "cmd.replace(/\"/g, '') + other + \"a\""],
    ["cmd = x?.y ?? other;"],
    ["cmd\n = other;"],
    ["cmd = { a: other }; exec(cmd.a);", "cmd.a"],
    ["cmd = [other]; exec(cmd[0]);", "cmd[0]"],
    ["cmd = [...other]; exec(cmd.join(' '));", "cmd.join(' ')"],
    ["cmd = await other;"],
  ],
  python: [
    ["cmd = other"],
    ["cmd.x = other\nos.system(cmd.x)", "cmd.x"],
    ["cmd.x = other"],
    ["cmd[0] = other\nos.system(cmd[0])", "cmd[0]"],
    ["cmd[\"a\"] = other"],
    ["cmd = 'a' \\\n  + other"],
    ["cmd = (\n  'a'\n  + other)"],
    ["x, cmd = 1, other"],
    ["cmd, x = other"],
    ["(x, cmd) = other"],
    ["x, (y, cmd) = other"],
    ["x = cmd = other"],
    ["if (cmd := other):\n  pass"],
    ["cmd: str = other"],
    ["cmd += other"],
    ["for cmd in other:\n  os.system(cmd)"],
    ["for x, cmd in other:\n  os.system(cmd)"],
    ["with other as cmd:\n  os.system(cmd)"],
    ["with open(other) as cmd:\n  os.system(cmd)"],
    ["with g(other) as cmd:\n  os.system(cmd)"],
    ["[os.system(cmd) for cmd in other]"],
    ["# don't\ncmd = other\n# isn't"],
    ["cmd = f'a {other}'"],
    ["cmd = 'a' if x else other"],
    ["x = 1; cmd = other"],
    ["x = \"\"\"it's\"\"\"\ncmd = other"],
    ["[x, cmd] = other"],
    ["(x, (y, cmd)) = other"],
    ["cmd, = other"],
    ["cmd.x, x = other, 1\nos.system(cmd.x)", "cmd.x"],
    ["cmd, other = other, cmd"],
    ["x = other\ncmd = x"],
    ["global zz\ncmd = other"],
    ["while cmd := other.pop():\n  os.system(cmd)"],
    ["with g(other) as (x, cmd):\n  os.system(cmd)"],
    ["with g(x) as y, g(other) as cmd:\n  os.system(cmd)"],
    ["with (g(other) as cmd):\n  os.system(cmd)"],
    ["for i, (a, cmd) in enumerate(other):\n  os.system(cmd)"],
    ["[os.system(cmd) for x, cmd in other]"],
    ["[os.system(cmd) for x in y if (cmd := other)]"],
    ["cmd = f'{other[\"a\"]}'"],
    ["cmd = f'{other:>10}'"],
    ["cmd = 'a %s' % other"],
    ["cmd = 'a {}'.format(other)"],
    ["cmd = 'a {b}'.format(b=other)"],
    ["cmd = ('a '\n 'b ' + other)"],
    ["cmd = ' '.join(['a', other])"],
    ["cmd = ['a', other]\nos.system(' '.join(cmd))", "' '.join(cmd)"],
    ["cmd = {'a': other}\nos.system(cmd['a'])", "cmd['a']"],
    ["cmd %= other"],
    ["try:\n  cmd = other\nexcept E:\n  pass"],
    ["if x: cmd = other"],
    ["cmd = (  # it's\n  other)"],
    ["cmd = x if y else (\n other)"],
    ["cmd, *x = other"],
    ["cmd['a']['b'] = other\nos.system(cmd['a']['b'])", "cmd['a']['b']"],
    ["cmd.a.b = other\nos.system(cmd.a.b)", "cmd.a.b"],
  ],
  php: [
    ["$cmd->{'x'} = $other;"],
    ["$cmd{0} = $other;"],
    ["$cmd->x{0} = $other;"],
    ["$cmd->{$a} = $other;"],
    ["$cmd = $other;"],
    ["$cmd->x = $other; system($cmd->x);", "$cmd->x"],
    ["$cmd->x = $other;"],
    ["$cmd['a'] = $other; system($cmd['a']);", "$cmd['a']"],
    ["$cmd['a'] = $other;"],
    ["$cmd = 'a'\n . $other;"],
    ["$cmd /* c */ = $other;"],
    ["list($x, $cmd) = $other;"],
    ["[$x, $cmd] = $other;"],
    ["list($x, list($y, $cmd)) = $other;"],
    ["foreach ($other as $cmd) { system($cmd); }"],
    ["foreach ($other as $k => $cmd) { system($cmd); }"],
    ["foreach ($other as $cmd => $v) { system($cmd); }"],
    ["$cmd .= $other;"],
    ["$cmd ??= $other;"],
    ["$cmd = \"a $other\";"],
    ["$cmd = \"a $other->x\";"],
    ["$cmd = \"a {$other->x}\";"],
    ["// don't\n$cmd = $other;\n// isn't"],
    ["# don't\n$cmd = $other;\n# isn't"],
    ["$cmd = <<<EOT\na $other\nEOT;"],
    ["$cmd = sprintf('%s', $other);"],
    ["$cmd = $x ? 'a' : $other;"],
    ["$x = $cmd = $other;"],
    ["static $z; $cmd = $other;"],
    ["['k' => $cmd] = $other;"],
    ["[$cmd->x, $x] = $other; system($cmd->x);", "$cmd->x"],
    ["$cmd =& $other;"],
    ["if ($cmd = $other) { system($cmd); }"],
    ["while ($cmd = array_pop($other)) { system($cmd); }"],
    ["while ($cmd = $other->fetch()) { system($cmd); }"],
    ["system('a ' . $other);", "'a ' . $other"],
    ["system($cmd . $other);", "$cmd . $other"],
    ["$cmd = 'a'.$other;"],
    ["$cmd = 'it\\'s' . $other;"],
    ["$cmd = \"a ${other}\";"],
    ["$cmd = \"a {$other['x']} b\";"],
    ["$cmd = \"a $other[x]\";"],
    ["$x = <<<'E'\n it's\nE;\n$cmd = $other;"],
    ["?>it's<?php $cmd = $other;"],
    ["foreach ($other as $cmd): system($cmd); endforeach;"],
    ["$cmd = trim($other);"],
    ["$cmd = ['a', $other]; system($cmd[1]);", "$cmd[1]"],
    ["$x = $other; $cmd = $x;"],
    ["static $cmd; $cmd = $other;"],
  ],
  go: [
    ["cmd = other"],
    ["cmd.X = other; exec.Command(\"sh\", \"-c\", cmd.X).Run()", "cmd.X"],
    ["cmd.X = other"],
    ["cmd[0] = other; exec.Command(\"sh\", \"-c\", cmd[0]).Run()", "cmd[0]"],
    ["cmd = \"a\" +\n other"],
    ["x, cmd = \"a\", other"],
    ["cmd, x = g(other)"],
    ["if cmd, err := g(other); err == nil {\n exec.Command(\"sh\", \"-c\", cmd).Run()\n}"],
    ["for _, cmd := range other {\n exec.Command(\"sh\", \"-c\", cmd).Run()\n}"],
    ["for _, cmd = range other {\n exec.Command(\"sh\", \"-c\", cmd).Run()\n}"],
    ["cmd += other"],
    ["*cmd = other; exec.Command(\"sh\", \"-c\", *cmd).Run()", "*cmd"],
    ["cmd = append(cmd, other)"],
    ["// don't\ncmd = other\n// isn't"],
    ["var cmd string = other; exec.Command(\"sh\", \"-c\", cmd).Run()"],
    ["x := '\"'; cmd = other; y := '\"'"],
    ["cmd.X, x = other, \"a\"; exec.Command(\"sh\", \"-c\", cmd.X).Run()", "cmd.X"],
    ["var cmd *T = other; exec.Command(\"sh\", \"-c\", cmd).Run()"],
    ["var cmd []string = other; exec.Command(\"sh\", \"-c\", cmd[0]).Run()", "cmd[0]"],
    ["var (\n a = 1\n cmd = other\n)\nexec.Command(\"sh\", \"-c\", cmd).Run()"],
    ["switch cmd := other.(type) {\ncase string:\n exec.Command(\"sh\", \"-c\", cmd).Run()\n}"],
    ["cmd = <-other"],
    ["cmd, ok := <-other; exec.Command(\"sh\", \"-c\", cmd, ok).Run()", "cmd, ok"],
    ["select {\ncase cmd := <-other:\n exec.Command(\"sh\", \"-c\", cmd).Run()\n}"],
    ["cmd = T{X: other}; exec.Command(\"sh\", \"-c\", cmd.X).Run()", "cmd.X"],
    ["x = `it's \"`; cmd = other"],
    ["cmd = fmt.Sprintf(\"%s\", other)"],
    ["for cmd := other; cmd != \"\"; cmd = g(cmd) {\n exec.Command(\"sh\", \"-c\", cmd).Run()\n}"],
    ["if cmd = other; x == \"\" {\n exec.Command(\"sh\", \"-c\", cmd).Run()\n}"],
    ["cmd[\"a\"], x = other, y; exec.Command(\"sh\", \"-c\", cmd[\"a\"]).Run()", "cmd[\"a\"]"],
    ["cmd, other = other, cmd"],
    ["for i, cmd := range strings.Split(other, \",\") {\n exec.Command(\"sh\", \"-c\", cmd, i).Run()\n}", "cmd, i"],
    ["if x == \"\" {\n cmd = y\n} else {\n cmd = other\n}"],
  ],
  ruby: [
    ["cmd = other"],
    ["cmd.x = other\nsystem(cmd.x)", "cmd.x"],
    ["cmd = 'a' +\n other"],
    ["cmd = 'a'\n .concat(other)"],
    ["x, cmd = 'a', other"],
    ["cmd, x = other"],
    ["cmd ||= other"],
    ["cmd += other"],
    ["cmd = if x then 'a' else other end"],
    ["cmd = if x\n 'a'\nelse\n other\nend"],
    ["cmd = begin\n other\nend"],
    ["cmd = \"a #{other}\""],
    ["# don't\ncmd = other\n# isn't"],
    ["cmd.concat(other)"],
    ["cmd = other if x"],
    ["x = %w(it's)\ncmd = other"],
    ["(x, cmd), y = other"],
    ["cmd.x, x = other\nsystem(cmd.x)", "cmd.x"],
    ["cmd&.x = other\nsystem(cmd.x)", "cmd.x"],
    ["cmd = %Q(a #{other})"],
    ["cmd = %(a #{other})"],
    ["x = :\"it's\"\ncmd = other"],
    ["x = y =~ /'/\ncmd = other"],
    ["while cmd = other.shift\n system(cmd)\nend"],
    ["if (cmd = other)\n system(cmd)\nend"],
    ["cmd = other unless x"],
    ["cmd = x ? 'a' : other"],
    ["cmd = 'a %s' % other"],
    ["cmd = format('a %s', other)"],
    ["x = <<-'E'\n it's\nE\ncmd = other"],
    ["cmd = \"a \\\" #{other[\"k\"]}\""],
    ["cmd =\n other"],
    ["x && cmd = other"],
    ["x and cmd = other"],
    ["cmd = 'a' 'b' + other"],
    ["cmd = ['a', other].join(' ')"],
    ["cmd = `ls #{other}`"],
    ["x = ?'\ncmd = other"],
  ],
  java: [
    ["cmd = other;"],
    ["cmd.x = other; Runtime.getRuntime().exec(cmd.x);", "cmd.x"],
    ["cmd.x = other;"],
    ["cmd[0] = other; Runtime.getRuntime().exec(cmd[0]);", "cmd[0]"],
    ["cmd[0] = other;"],
    ["cmd = \"a\"\n + other;"],
    ["cmd /* c */ = other;"],
    ["for (String cmd : other) { Runtime.getRuntime().exec(cmd); }"],
    ["for (String c : other) { Runtime.getRuntime().exec(c); }", "c", "c"],
    ["cmd.setX(other); Runtime.getRuntime().exec(cmd.getX());", "cmd.getX()"],
    ["cmd += other;"],
    ["cmd = x == null\n ? \"a\"\n : other;"],
    ["char q = '\"'; cmd = other; char p = '\"';"],
    ["// don't\ncmd = other;\n// isn't"],
    ["try (R cmd = g(other)) { Runtime.getRuntime().exec(cmd); }"],
    ["(cmd).x = other; Runtime.getRuntime().exec(cmd.x);", "cmd.x"],
    ["String a = x, cmd2 = other; Runtime.getRuntime().exec(cmd2);", "cmd2", "cmd2"],
    ["String t = \"\"\"\n it's \"a\" \\\"\"\" b\n \"\"\"; cmd = other;"],
    ["while ((cmd = other.readLine()) != null) { Runtime.getRuntime().exec(cmd); }"],
    ["if ((cmd = other) != null) { Runtime.getRuntime().exec(cmd); }"],
    ["x = cmd = other;"],
    ["cmd.setX(other); Runtime.getRuntime().exec(cmd);"],
    ["cmd = (String) other;"],
    ["for (cmd = other; cmd != null; cmd = null) { Runtime.getRuntime().exec(cmd); }"],
    ["this.z = other; cmd = this.z;"],
  ],
  csharp: [
    ["cmd.@x = other;"],
    ["cmd = other;"],
    ["cmd.X = other; Process.Start(\"sh\", cmd.X);", "cmd.X"],
    ["cmd.X = other;"],
    ["cmd[0] = other;"],
    ["cmd = \"a\"\n + other;"],
    ["cmd /* c */ = other;"],
    ["(x, cmd) = (x, other);"],
    ["(x, cmd) = other;"],
    ["var (z, cmd2) = other; Process.Start(\"sh\", cmd2);", "cmd2", "cmd2"],
    ["foreach (var cmd in other) { Process.Start(\"sh\", cmd); }"],
    ["foreach (var (z, cmd) in other) { Process.Start(\"sh\", cmd); }"],
    ["if (other is string cmd) { Process.Start(\"sh\", cmd); }"],
    ["cmd ??= other;"],
    ["cmd = $\"a {other}\";"],
    ["cmd = $\"a {other:x}\";"],
    ["x = @\"a\\\"; cmd = other;"],
    ["var q = '\"'; cmd = other; var z = '\"';"],
    ["// don't\ncmd = other;\n// isn't"],
    ["using (var cmd = g(other)) { Process.Start(\"sh\", cmd); }"],
    ["cmd = cmd with { X = other };"],
    ["cmd = new T { X = other }; Process.Start(\"sh\", cmd.X);", "cmd.X"],
    ["cmd = new[] { other }; Process.Start(\"sh\", cmd[0]);", "cmd[0]"],
    ["#region don't\ncmd = other;\n#endregion"],
    ["x = \"\"\"it's \"a\" \"\"\"; cmd = other;"],
    ["cmd = $@\"a\\{other}\";"],
    ["cmd = $\"a {other[\"k\"]} b\";"],
    ["cmd = string.Format(\"{0}\", other);"],
    ["while ((cmd = other.ReadLine()) != null) { Process.Start(\"sh\", cmd); }"],
    ["(cmd).X = other; Process.Start(\"sh\", cmd.X);", "cmd.X"],
    ["cmd.X.Y = other; Process.Start(\"sh\", cmd.X.Y);", "cmd.X.Y"],
    ["cmd = x == null\n ? \"a\"\n : other;"],
  ],
  kotlin: [
    ["cmd.`x` = other"],
    ["cmd = other"],
    ["cmd.x = other\nRuntime.getRuntime().exec(cmd.x)", "cmd.x"],
    ["cmd.x = other"],
    ["cmd[0] = other"],
    ["cmd = \"a\" +\n other"],
    ["cmd = other\n .trim()"],
    ["cmd = x\n ?: other"],
    ["cmd /* c */ = other"],
    ["val cmd: String = other\nRuntime.getRuntime().exec(cmd)"],
    ["for (cmd in other) { Runtime.getRuntime().exec(cmd) }"],
    ["for ((z, cmd) in other) { Runtime.getRuntime().exec(cmd) }"],
    ["cmd = if (x == y) other else y"],
    ["cmd = if (x == y)\n y\n else\n other"],
    ["cmd = \"a $other\""],
    ["cmd = \"a ${other.x}\""],
    ["// don't\ncmd = other\n// isn't"],
    ["val q = '\"'\ncmd = other\nval z = '\"'"],
    ["cmd += other"],
    ["cmd = other as String"],
    ["cmd = listOf(\"a\", other)"],
    ["val q = \"\"\"it's \"a\" $x\"\"\"\ncmd = other"],
    ["cmd = \"\"\"a $other\"\"\""],
    ["cmd = x\ncmd = other"],
    ["if (x == y) cmd = other"],
    ["cmd = \"a\"\n .plus(other)"],
    ["/* a /* it's */ b */ cmd = other"],
    ["var c2: String = other; Runtime.getRuntime().exec(c2)", "c2", "c2"],
    ["cmd = \"a\" + // it's\n other"],
  ],
  rust: [
    ["cmd.0 = other;"],
    ["cmd.0.x = other;"],
    ["cmd.0[0] = other;"],
    ["cmd.0.1 = other;"],
    ["cmd.x.0 = other;"],
    ["cmd = other;"],
    ["cmd.x = other; Command::new(\"sh\").arg(\"-c\").arg(cmd.x).output();", "cmd.x"],
    ["cmd = x\n + other;"],
    ["let cmd = other; Command::new(\"sh\").arg(\"-c\").arg(cmd).output();"],
    ["for cmd in other { Command::new(\"sh\").arg(\"-c\").arg(cmd).output(); }"],
    ["*cmd = other;"],
    ["cmd = format!(\"a {}\", other);"],
    ["cmd = if x == y { other } else { y };"],
    ["let r: &'a str = x; cmd = other; let s: &'a str = y;"],
    ["let c2: String = other; Command::new(\"sh\").arg(\"-c\").arg(c2).output();", "c2", "c2"],
    ["let mut c2 = other; Command::new(\"sh\").arg(\"-c\").arg(c2).output();", "c2", "c2"],
    ["let r = r#\"it's \" x\"#; cmd = other;"],
    ["let q = '\"'; cmd = other; let z = '\"';"],
    ["cmd = { other };"],
    ["cmd += &other;"],
    ["cmd = format!(\"a {}\", &other);"],
    ["/* a /* it's */ b */ cmd = other;"],
  ],
  c: [
    ["cmd = other;"],
    ["cmd->x = other; system(cmd->x);", "cmd->x"],
    ["cmd[0] = other;"],
    ["*cmd = other;"],
    ["sprintf(cmd, \"a %s\", other);"],
    ["snprintf(cmd, 9, \"a %s\", other);"],
    ["strcpy(cmd, other);"],
    ["strcat(cmd, other);"],
    ["cmd = x ? y : other;"],
    ["cmd = (char *)other;"],
    ["char *c = other; system(c);", "c", "c"],
    ["*cmd++ = other;"],
    ["cmd[1] = other;"],
    ["(*cmd).x = other; system(cmd->x);", "cmd->x"],
    ["char *a = x, *c2 = other; system(c2);", "c2", "c2"],
    ["while ((cmd = other)) { system(cmd); }"],
    ["char q = '\"'; cmd = other; char z = '\"';"],
    ["#define X it\n cmd = other;"],
  ],
};

// What only reads the name, in as many places as it can stand.
const READS = {
  javascript: "if (cmd) { exec(cmd); } return { cmd, a: cmd, [cmd]: 1, ...cmd }; f(cmd, 1)[cmd]; x = cmd ? cmd : y; for (const c of cmd) g(c); cmd === 1 && `a ${cmd}` + cmd; x.cmd = other; x[cmd] = other; typeof cmd; (a) => cmd; /cmd = other/.test(cmd); 'cmd = other'; // cmd = other\n cmd++",
  typescript: "const x: string = cmd; f(cmd as string, cmd!); return cmd satisfies T; x.cmd = other",
  python: "x = cmd\nif cmd and not cmd: pass\nreturn {'a': cmd, cmd: 1}, [cmd], cmd[1:], f'{cmd}', cmd\nf(cmd, *cmd, **cmd)\nx.cmd = other\nx[cmd] = other\nfor c in cmd:\n  g(c)\n# cmd = other\n'''cmd = other'''\nassert cmd == 1\nx = 1 if cmd else 2\nwith cmd as z: pass",
  php: "$x = $cmd; if ($cmd) { f($cmd, [$cmd => 1]); } return $cmd . 'a' . $x[$cmd]; foreach ($cmd as $c) { g($c); } $x->cmd = $other; $x[$cmd] = $other; echo $cmd; \"a $cmd\"; // $cmd = $other\n # $cmd = $other\n '$cmd = $other';",
  go: "x := cmd\nif cmd != nil && !cmd {\n f(cmd, cmd...)\n}\nfor _, c := range cmd {\n g(c)\n}\nreturn T{A: cmd}, cmd[1:], *cmd\nx.cmd = other\nx[cmd] = other\n// cmd = other\n`cmd = other`\nswitch cmd {\ncase 1:\n}\n",
  ruby: "x = cmd\nputs cmd if cmd\nf(cmd, a: cmd, *cmd)\nreturn cmd, [cmd], {cmd => 1}, \"a #{cmd}\", :cmd, cmd[1]\nx.cmd = other\nx[cmd] = other\nunless cmd\n g\nend\n# cmd = other\ncmd == 1 ? cmd : 2\nf cmd\n",
  java: "String x = cmd; if (cmd != null) { f(cmd, (String) cmd); } return cmd + \"cmd = other\" + x[cmd]; for (String c : cmd) { g(c); } this.cmd = other; x[cmd] = other; // cmd = other\n if (cmd instanceof String) { } a -> cmd;",
  csharp: "var x = cmd; if (cmd != null) { f(cmd, $\"a {cmd}\"); } return cmd ?? x[cmd]; foreach (var c in cmd) { g(c); } this.cmd = other; x[cmd] = other; // cmd = other\n if (cmd is string) { } a => cmd;",
  kotlin: "val x = cmd\nif (cmd != null) f(cmd, \"a $cmd ${cmd}\")\nreturn cmd ?: x[cmd]\nfor (c in cmd) { g(c) }\nthis.cmd = other\nx[cmd] = other\n// cmd = other\nwhen (cmd) { }\n",
  rust: "let x = cmd; if cmd == 1 { f(cmd, *cmd); } for c in cmd { g(c); } self.cmd = other; x[cmd] = other; return cmd; // cmd = other\n match cmd { _ => cmd }",
  c: "char *x = cmd; if (cmd != 0) { x = cmd + 1; } return cmd ? x[cmd] : *cmd; x->cmd = other; x[cmd] = other; /* cmd = other */",
};

test("a name that anything else is given to, in a way semgrep follows, is never said to be given nothing", () => {
  for (const [lang, forms] of Object.entries(GIVES)) {
    const own = lang === "php" ? "$cmd" : "cmd";
    for (const [source, value = own, name = own] of forms) assert.notEqual(leftAt(value, new Set([name]), source, lang), "none", `${lang}: ${source}`);
  }
});

test("a name with something after it that is not known here cannot be told", () => {
  const given = (lang, source) => givenTo("cmd", wordsOf(source, lang), lang)?.map((l) => l.map((t) => t.v).join(" ")) ?? null;
  for (const [lang, source, is] of [
    ["cpp", "cmd.*p = a;", null],
    ["cpp", "cmd->*p = a;", null],
    ["cpp", "(cmd).*p = a;", null],
    ["cpp", "std::string cmd{a};", ["a"]],
    ["cpp", "char cmd[9]{a};", ["a"]],
    ["cpp", "char cmd[9][9]{a};", ["a"]],
    ["cpp", "auto [cmd, x](a);", ["a"]],
    ["cpp", "const auto& [x, cmd]{a};", ["a"]],
    ["cpp", "auto&& [cmd](a);", ["a"]],
    ["cpp", "auto [cmd] = a;", ["a"]],
    ["cpp", "x = [cmd](T a) { b; };", []],
    ["cpp", "f(&[cmd](T a) { b; });", []],
    ["cpp", "auto [cmd, x]; (a);", []],
    ["java", "x = [cmd](a);", []],
    ["javascript", "auto[cmd](a);", []],
    ["csharp", "cmd!.X = a;", ["a"]],
    ["csharp", "cmd.X! = a;", ["a"]],
    ["csharp", "cmd![0] = a;", ["a"]],
    ["csharp", "cmd?[0] = a;", ["a"]],
    ["csharp", "x = cmd != a;", []],
    ["csharp", "x = cmd ? [a] : b;", []],
    ["csharp", "x = cmd?[0];", []],
    ["java", "x = cmd {a}", []],
    ["cpp", "x = cmd.y {a}", []],
    ["java", "cmd.<T>f(a);", null],
    ["csharp", "cmd.@(a);", null],
    ["csharp", "b.@x = cmd.@y;", []],
    ["javascript", "b = cmd.#y; c", []],
    ["javascript", "b = cmd?.[0]; c", []],
    ["javascript", "b = cmd?.(c); d", []],
    ["javascript", "cmd?.[0].y(a); c", ["a"]],
    ["go", "b := cmd.(T)", []],
    ["go", "cmd.(*T).x = a", ["a"]],
    ["rust", "let b = cmd.0.y();", []],
    ["php", "$b = cmd->{'x'};", []],
    ["php", "class A extends cmd { const B = 1; } $x = 2;", []],
  ])
    assert.deepEqual(given(lang, source), is, `${lang}: ${source}`);
  assert.deepEqual(givenTo("$cmd", wordsOf("class A extends $cmd { } x = a;", "javascript"), "javascript"), []);
});

test("a value can start, or go on, after a line break, a blank line or a comment line", () => {
  // `@` is where the line breaks.
  const all = ["cmd =@ other", "cmd +=@ other", "cmd.x =@ other", "cmd[0] =@ other"];
  const forms = {
    javascript: [...all, "[cmd] =@ other", "({ a: cmd } =@ other)", "const { cmd } =@ other", "cmd = await@ other", "cmd = typeof@ other", "cmd = !@ other", "cmd =!@ other", "cmd = x?@ other : y", "cmd = x +@ other", "cmd = x@ + other"],
    typescript: [...all, "let cmd: string@ = other", "let cmd:@ string = other", "let cmd: A |@ B = other", "let cmd: { a: string }@ = other", "let cmd: Map<A, B> = other@", "let [cmd]: T =@ other"],
    kotlin: [...all, "val (cmd, y) =@ other", "val cmd: String@ = other", "val cmd:@ String = other", "val cmd: Map<A, B> =@ other", "cmd = x ?:@ other", "cmd = x ?: if (y)@ other@ else y", "cmd = !@ other"],
    ruby: [...all, "cmd, x =@ other", "cmd,@ x = other, 1", "(cmd, x), y =@ other", "cmd <<@ other", "cmd = x ?@ other : x", "cmd = x || begin@ other@ end", "cmd = x rescue@ other", "cmd = x@ .y(other)", "for cmd in@ other do end"],
    go: [...all, "cmd :=@ other", "cmd, x :=@ g(other)", "cmd,@ x = other, 1", "cmd = <-@ other", "cmd <-@ other", "for _, cmd := range@ other { }", "for _, cmd :=@ range other { }", "var cmd *@ T = other", "if cmd :=@ other; x { }"],
    python: ["cmd = (@ other)", "cmd = g(@ other)", "(cmd,@ x) = other", "f(cmd :=@ other)"],
    php: ["$cmd =@ $other;", "$cmd .=@ $other;", "[$cmd] =@ $other;", "list($cmd) =@ $other;"],
    java: ["cmd =@ other;", "cmd +=@ other;", "String@ cmd@ =@ other;", "for (T cmd :@ other) { }"],
    csharp: ["cmd =@ other;", "cmd +=@ other;", "(cmd, x) =@ other;", "foreach (var cmd in@ other) { }"],
    rust: ["cmd =@ other;", "cmd +=@ other;", "let (cmd, x) =@ other;", "let cmd:@ A<B, C>@ =@ other;", "for cmd in@ other { }"],
    c: ["cmd =@ other;", "cmd +=@ other;", "*cmd =@ other;"],
    cpp: ["cmd =@ other;", "auto [cmd, x] =@ other;", "cmd <<@ other;"],
  };
  for (const [lang, sources] of Object.entries(forms)) {
    const own = lang === "php" ? "$cmd" : "cmd";
    const note = ["python", "ruby"].includes(lang) ? "# note" : "// note";
    const known = new Set([own, "x", "y"]);
    for (const source of sources)
      for (const gap of ["\n", "\n\n", `\n${note}\n`, `\n\n ${note}\n\n ${note}\n`])
        assert.notEqual(leftAt(own, known, source.replaceAll("@", gap), lang), "none", `${lang}: ${JSON.stringify(source.replaceAll("@", gap))}`);
  }
});

test("a value ends with its line where the language ends it", () => {
  for (const [lang, source] of [
    ["javascript", "cmd = x\nz = other"],
    ["javascript", "switch (x) { case cmd:\n z = other }"],
    ["typescript", "cmd = x!\nz = other"],
    ["typescript", "let cmd: A\nz = other"],
    ["python", "cmd = x\nz = other"],
    ["python", "if cmd:\n z = other"],
    ["kotlin", "cmd = x!!\nz = other"],
    ["kotlin", "val cmd: String\nz = other"],
    ["ruby", "cmd = x.empty?\nz = other"],
    ["ruby", "cmd = x.strip!\nz = other"],
    ["ruby", "cmd = x if y\nz = other"],
    ["ruby", "for cmd in x\n z = other\nend"],
    ["go", "cmd = x\nz = other"],
    ["go", "cmd++\nz = other"],
    ["go", "cmd = x\n*z = other"],
    ["ruby", "cmd = x\n[z].each { other }"],
    ["typescript", "(cmd: A, z = other) => cmd"],
    ["typescript", "let cmd: A<B<C>>, z = other"],
  ])
    assert.equal(leftAt("cmd", new Set(["cmd", "x", "y"]), source, lang), "none", `${lang}: ${source}`);
});

test("a value with nothing in it, or that stops at a sign, cannot be told", () => {
  for (const [lang, source] of [
    ["javascript", "cmd = ;"],
    ["javascript", "cmd ="],
    ["javascript", "cmd = \n"],
    ["javascript", "cmd = a + ;"],
    ["javascript", "for (const cmd of ) b"],
    ["python", "cmd =\nb"],
    ["python", "cmd = a +\nb"],
    ["python", "for cmd in :\n b"],
    ["go", "cmd <- ;"],
  ])
    assert.equal(givenTo("cmd", wordsOf(source, lang), lang), null, `${lang}: ${source}`);
  // Nor can a call that was reported for no name.
  assert.equal(leftAt('"a"', new Set(), 'exec("a");'), "open");
  assert.equal(leftAt('"a"', new Set(["cmd"]), 'exec("a");'), "none");
});

test("what a function gives back is asked about where the function is itself a value", () => {
  const left = (lang, source, value = "cmd", params = ["cmd"]) => leftAt(value, new Set(params), source, lang);
  for (const [lang, source, value, params] of [
    ["javascript", "(cmd, get) => { cmd = get(); exec(cmd); }"],
    ["javascript", "(cmd, get) => { exec(get()); }", "get()"],
    ["javascript", "(cmd) => { const get = () => other; cmd = get(); exec(cmd); }"],
    ["javascript", "(cmd) => { cmd = other; exec(cmd()); }", "cmd()"],
    ["javascript", "(cmd, x) => { x = other; cmd = x(); exec(cmd); }", "cmd", ["cmd", "x"]],
    ["python", "def f(cmd, get):\n  cmd = get()\n  os.system(cmd)"],
    ["go", "func f(cmd string, get func() string) { cmd = get(); g(cmd) }"],
    ["php", "function f($cmd, $get) { $cmd = $get(); system($cmd); }", "$cmd", ["$cmd"]],
  ])
    assert.equal(left(lang, source, value, params), "open", `${lang}: ${source}`);
  for (const [lang, source, value, params] of [
    ["javascript", "(cmd) => { cmd = trim(cmd); exec(cmd); }"],
    ["javascript", "(cmd) => { a.trim = b; cmd = trim(cmd); exec(cmd); }"],
    ["javascript", "(cmd) => { exec(cmd()); }", "cmd()"],
    ["python", "def get(): pass\ndef f(cmd):\n  cmd = get()\n  os.system(cmd)"],
    ["php", "function f($cmd) { f(get); $cmd = get(); system($cmd); }", "$cmd", ["$cmd"]],
    ["java", "void f(String cmd, T get) { cmd = get(); }"],
    ["ruby", "def f(cmd, get)\n cmd = get()\nend"],
    ["cpp", "cmd = trim(cmd); trim(other);"],
    ["cpp", "trim(other); system(trim(cmd));", "trim(cmd)"],
  ])
    assert.equal(left(lang, source, value, params), "none", `${lang}: ${source}`);
});

test("a name that is only read is given nothing", () => {
  for (const [lang, source] of Object.entries(READS)) assert.deepEqual(givenTo(lang === "php" ? "$cmd" : "cmd", wordsOf(source, lang), lang), [], lang);
});

test("what a name is given is read whole, and no further", () => {
  const given = (source, lang = "javascript", name = "cmd") => givenTo(name, wordsOf(source, lang), lang)?.map((l) => l.filter((t) => t.k !== "line").map((t) => t.v).join(" "));
  assert.deepEqual(given("cmd = a, b = c; d"), ["a"]);
  assert.deepEqual(given("cmd = a\nb = c"), ["a"]);
  assert.deepEqual(given("cmd = a +\n b\nc"), ["a + b"]);
  assert.deepEqual(given("cmd = f(a,\n b)\nc"), ["f ( a , b )"]);
  assert.deepEqual(given("cmd = a\nb = c", "python"), ["a"]);
  assert.deepEqual(given("cmd, x = a, b\nc", "python"), ["a , b"]);
  assert.deepEqual(given("cmd = a + \\\n b\nc", "python"), ["a + b"]);
  assert.deepEqual(given("$cmd = $a\n . $b; $c", "php", "$cmd"), ["$a + $b"]);
  assert.deepEqual(given("if cmd := f(a); b {\n c\n}", "go"), ["f ( a )"]);
  assert.deepEqual(given("cmd = a\n .b(c)\nd", "ruby"), ["a . b ( c )"]);
  assert.deepEqual(given("for (const cmd of a) { b }"), ["a"]);
  assert.deepEqual(given("for cmd in a:\n b", "python"), ["a"]);
});

test("a method may put what it is given in the object, unless its result is what it is called for", () => {
  assert.equal(leftAt("cmd", new Set(["cmd"]), "cmd.concat(other)\nsystem(cmd)", "ruby"), "open");
  assert.equal(leftAt("cmd", new Set(["cmd"]), "x = cmd.concat(other)\nsystem(cmd)", "ruby"), "open");
  assert.equal(leftAt("cmd", new Set(["cmd"]), "x = y; cmd.setX(other); exec(cmd);", "java"), "open");
  assert.equal(leftAt("cmd", new Set(["cmd"]), "x = cmd.setX(other); exec(cmd);", "java"), "open", "one named as a setter puts it there");
  assert.equal(leftAt("cmd", new Set(["cmd"]), "x = cmd.indexOf(other); exec(cmd);", "java"), "none");
  assert.equal(leftAt("cmd", new Set(["cmd"]), "x && cmd.indexOf(other); exec(cmd);"), "none", "one that only reads");
  assert.equal(leftAt("cmd", new Set(["cmd"]), "x && cmd.fill(other); exec(cmd);"), "open");
  assert.equal(leftAt("cmd", new Set(["cmd"]), "x = cmd[other]; exec(cmd);", "java"), "none", "an index is where it is looked for");
});

test("where the source or a mention of the name cannot be followed, that is what is said", () => {
  for (const [lang, source] of [
    ["javascript", "x = 'a"],
    ["javascript", "f(a]"],
    ["javascript", "f(a"],
    ["python", "x = 'a\n"],
    ["python", '"""a'],
    ["ruby", "x = <<~SQL\n a"],
    ["ruby", "%w(a b"],
    ["ruby", "=begin\n a"],
    ["php", "$x = <<<SQL\n a"],
    ["java", "/* a"],
    ["kotlin", "/* /* a */"],
    ["cpp", 'x = R"(a)";'],
    ["csharp", 'x = """"a"""";'],
    ["cobol", "a"],
  ])
    assert.equal(wordsOf(source, lang), null, `${lang}: ${source}`);
  for (const [lang, source] of [
    ["ruby", "cmd = if a\n b\nend"],
    ["ruby", "cmd = a.map do |x|\n x\nend"],
    ["kotlin", "cmd = when (a) { else -> b }"],
    ["cpp", "in >> cmd;"],
    ["java", "cmd @ a"],
    ["java", "cmd cmd2 a"],
    ["go", "x = &cmd"],
  ])
    assert.equal(givenTo("cmd", wordsOf(source, lang), lang), null, `${lang}: ${source}`);
});

test("the names a value is made of, without its properties, functions, words and strings", () => {
  const both = (t, lang = "javascript") => {
    const { values, receivers } = namesOf(wordsOf(t, lang));
    return [[...values].sort(), [...receivers].sort()];
  };
  assert.deepEqual(both('"return " + b'), [["b"], []]);
  assert.deepEqual(both("a.b.c + d(e)"), [["a", "e"], []]);
  assert.deepEqual(both("$.trim(x)"), [["x"], ["$"]]);
  assert.deepEqual(both("`ls ${dir + `/${name}`}`"), [["dir", "name"], []], "one in another");
  assert.deepEqual(both('f"ls {name}"', "python"), [["name"], []]);
  assert.deepEqual(both('"ls {name}"', "python"), [["name"], []], "which may be given its values later");
  assert.deepEqual(both('"ls $name {$a[$b]}"', "php"), [["$a", "$b", "$name"], []]);
  assert.deepEqual(both("'ls $name'", "php"), [[], []]);
  assert.deepEqual(both('"ls #{name}"', "ruby"), [["name"], []]);
  assert.deepEqual(both('"ls $name ${a.b}"', "kotlin"), [["a", "name"], []]);
  assert.deepEqual(both("[...more, null]"), [["more"], []]);
  assert.deepEqual(both("this.cmd"), [["this"], []]);
});

test("each language's strings, comments and signs are read as it writes them", () => {
  const reads = (lang, source) => wordsOf(source, lang)?.map((t) => (t.k === "line" ? "/" : t.v)).join(" ") ?? null;
  for (const [lang, source, read] of [
    ["javascript", "'it' + \"is\" + c", '"" + "" + c'],
    ["javascript", "`a ${{ b: 1 }.b} it's` + c", '"" + ( { b : 1 } . b ) + c'],
    ["javascript", "1.5 + x[0]", "1.5 + x [ 0 ]"],
    ["java", '"a \\" b" + c', '"" + c'],
    ["java", 'x = "a\n b";', null],
    ["csharp", '@"a ""b"" \\" + c', '"" + c'],
    ["csharp", '$"{{a}} {b}" + c', '"" + ( b ) + c'],
    ["csharp", 'a;\n  #region don\'t\nc', "a ; / / c"],
    ["csharp", 'x = $$"""{{a}}""";', null],
    ["python", "'''it's''' + c", '"" + c'],
    ["python", "rb'a' + c", '"" + c'],
    ["python", "a %(b, c)", "a % ( b , c )"],
    ["python", "f(a", null],
    ["csharp", '$"{new { A = b }} it\'s {c}"', '"" + ( new { A = b } ) + ( c )'],
    ["php", '"a $ b $c" . $d', '"" + $c + $d'],
    ["php", "?>it's<?php $c", "; $c"],
    ["php", "it's\n<?php $c", null],
    ["php", "<p>it's</p>\n<?= $c ?>", "$c ;"],
    ["php", "$a = <<<X\n it's $b\n X; $c", '$a = "" + $b ; $c'],
    ["php", "$a = <<<'X'\n it's $b\n X; $c", '$a = "" ; $c'],
    ["php", "#[A]\n$c # it's", "# [ A ] / $c"],
    ["kotlin", '"a $5 $b ${c}"', '"" + b + ( c )'],
    ["ruby", "f(<<~X, a)\n it's #{b}\nX\nc", 'f ( "" + ( b ) , a ) / / c'],
    ["ruby", "f(<<~'X')\n it's #{b}\nX\nc", 'f ( "" ) / / c'],
    ["ruby", "a = <<X\n #{b\nX\n", null],
    ["ruby", "%(a #{b)", null],
    ["ruby", "a << B", "a << B"],
    ["ruby", "%w(a (it's) \\) b) + c", '"" + c'],
    ["ruby", "%(a #{b}) + c", '"" + ( b ) + c'],
    ["ruby", "a % b", "a % b"],
    ["ruby", "a =~ /'/ && b / c", 'a =~ "" && b / c'],
    ["ruby", "x = ?' + c", 'x = "" + c'],
    ["ruby", 'f :"it\'s", :b, a ? b : c', 'f : "" , "" , a ? b : c'],
    ["ruby", "a\n=begin\nit's\n=end\nc", "a / / c"],
    ["ruby", "c\n__END__\nit's", "c /"],
    ["rust", 'r#"it\'s " x"# + c', '"" + c'],
    ["rust", "'\"' + '\\'' + c", '"" + "" + c'],
    ["rust", "x: &'a str", "x : & str"],
    ["go", "`it's \" \\` + c", '"" + c'],
    ["go", "1 // it's\nc", "1 / c"],
    // What is a string, a comment or an end in one language is code in another.
    ["javascript", "`a $b { c } {` + d", '"" + d'],
    ["c", '"a""b" + c', '"" "" + c'],
    ["cpp", '"a" + c', '"" + c'],
    ["java", "/* a /* b */ c / d * e", "c / d * e"],
    ["python", "a\n__END__\nc", "a / __END__ / c"],
    ["python", "a \\\n=begin\nc", "a = begin / c"],
    ["ruby", "x = a\n =begin\nc", "x = a / = begin / c"],
    ["ruby", "a <<B\nc", "a << B / c"],
    ["ruby", "a %(b)", "a % ( b )"],
    ["csharp", "a # b", "a # b"],
    ["python", "a // b", "a // b"],
    ["python", "f(a, *b) # /* c\nd", "f ( a , * b ) / d"],
    ["php", "use A\\B;\nc", "use A \\ B ; / c"],
    ["kotlin", "/* a */ b /* c */ d", "b d"],
    ["csharp", "a is B ?>c", "a is B ? > c"],
    ["ruby", "x __END__\nc", "x __END__ / c"],
    ["ruby", "x =begin\n a\nend", "x = begin / a / end"],
    ["python", 'R"a" + b', '"" + b'],
    ["javascript", "constructor + toString", "constructor + toString"],
  ])
    assert.equal(reads(lang, source), read, `${lang}: ${source}`);
});

test("a value put in a name by a sign, by its declaration, or by the statement around it", () => {
  const given = (lang, source) => givenTo("cmd", wordsOf(source, lang), lang)?.map((l) => l.filter((t) => t.k !== "line").map((t) => t.v).join(" ")) ?? null;
  for (const [lang, source, is] of [
    ["go", "cmd <- a\nb", ["a"]],
    ["ruby", "cmd << a\nb", ["a"]],
    ["cpp", "cmd << a; b", ["a"]],
    ["c", "x = cmd << a; b", []],
    ["cpp", "std::string cmd(a); b", ["a"]],
    ["java", "String cmd(a); b", []],
    ["go", "var cmd map[string]func(a, b) c = d", ["d"]],
    ["go", "go = &cmd", null],
    ["go", "f(a, &cmd)", ["a , &"]],
    ["python", "a\nwith b(c) as cmd:\n d", ["with b ( c )"]],
    ["python", "a; with b as cmd: d", ["with b"]],
    ["javascript", "for (const [a, cmd] of b.c(d)) e", ["b . c ( d )"]],
    ["javascript", "for (const cmd of a({ b: c }, d)) e", ["a ( { b : c } , d )"]],
    ["java", "cmd = (T)\n a; b", ["( T ) a"]],
    ["python", "f(cmd :=\n (b)\n (a)) + c", ["( b ) ( a )"]],
    ["rust", "if let Some(cmd) = a { b }", ["a"]],
    ["rust", "for cmd in a { b }", ["a"]],
    ["ruby", "for cmd in a do b\nend", ["a"]],
    ["ruby", "for cmd in a\n b\nend", ["a"]],
    ["java", "for (T cmd : a) b;", ["a"]],
    ["ruby", "f cmd + a", null],
    ["ruby", "@cmd; a", null],
    ["javascript", "f(cmd in a)", []],
    ["csharp", "x; if (a(() => { b; }) is string cmd) { }", ["a ( ( ) => { b ; } )"]],
    ["kotlin", "cmd = a\nelse b", null],
    ["ruby", "cmd << if a\n b\nend", null],
    ["ruby", "x = 1\ncmd.fill a\nb", null],
    // What one language does is not what another does.
    ["python", "cmd = a if b\\\n else c", ["a if b else c"]],
    ["python", "cmd = f(a)\nelse_ = b", ["f ( a )"]],
    ["python", "if x:\n cmd = a\nelse:\n b", ["a"]],
    ["typescript", "switch (a) { case cmd[0]:\n b = c }", []],
    ["go", "cmd = a\ndo(b)", ["a"]],
    ["go", "cmd = do", ["do"]],
    ["python", "cmd\n[x].fill(a)", []],
    ["python", "cmd\n(x).fill(a)", []],
    ["cpp", "n = cmd.find(a); b", []],
    ["javascript", "cmd! = a; b", ["a"]],
    ["typescript", "cmd!.x = a; b", ["a"]],
    ["csharp", "async T cmd() { }", []],
    // What stands beside or after it is another's.
    ["ruby", "for cmd in a; b; end", ["a"]],
    ["typescript", "(cmd: T) => 1; x = a", []],
    ["javascript", "f(cmd, x = a)", []],
    ["javascript", "x = [cmd, y]; z = a", []],
    ["python", "f(cmd, x=a)", []],
    ["javascript", "[cmd, x] = a; b", ["a"]],
    ["java", "f(a, cmd); x = b;", []],
    ["java", "int cmd, x = a;", []],
    ["javascript", "let cmd, x = a;", []],
    ["javascript", "const { cmd } = a; b", ["a"]],
    ["typescript", "function f(cmd: T) { } x = a; b", []],
    ["java", "x = a >> cmd; b", []],
    ["javascript", "if (cmd in a) b", []],
    ["javascript", "if (x in cmd) y = a", []],
    ["javascript", "const { cmd, x } = a.b; c", ["a . b"]],
    ["javascript", "f(x, { cmd }); for (const y of a) b", []],
  ])
    assert.deepEqual(given(lang, source), is, `${lang}: ${source}`);
  // What it stands in is only looked for so far.
  assert.equal(given("javascript", `for (const [${"a, ".repeat(300)}cmd] of b) c`), null);
  // A line of its own: what is done is done for the object.
  assert.deepEqual(given("python", "x = 1\ncmd.fill(a)\nb"), ["a"]);
  assert.deepEqual(given("python", "x[1]\ncmd.fill(a)\nb"), ["a"]);
  assert.deepEqual(given("python", "return cmd.fill(a)"), []);
  assert.deepEqual(given("python", "x = f(1,\ncmd.fill(a))\nb"), []);
  // An end without its start.
  for (const end of [")", "]", "}"]) assert.equal(wordsOf(`cmd ${end}`, "java"), null, end);
});

// Texts with CALL(x) in a comment, and in code that could be taken for one: in a string, after a string, a regular
// expression or a page's text that holds the signs of one, and where a comment ends sooner or later than it seems.
const COMMENTS = {
  blank: {
    c: [
      "// CALL(x)\ny();",
      "/* a\n CALL(x) */ y();",
      "s = \"http://a\"; // CALL(x)",
      "#if 0\n// CALL(x)\n#endif",
      "c = '\"'; /* CALL(x) */",
      "s = \"a\\\"b\"; // CALL(x)",
      "#include <sys/a.h> /* CALL(x) */",
    ],
    cpp: [
      "// CALL(x)\n",
    ],
    go: [
      "s := `a\"b`\n// CALL(x)\n",
      "r := '\"' // CALL(x)\n",
    ],
    java: [
      "// CALL(x)\n",
      "/** CALL(x) */ void m() {}",
    ],
    csharp: [
      "s = @\"c:\\\"; // CALL(x)\n",
      "/// <a>CALL(x)</a>\n",
    ],
    kotlin: [
      "/* a /* b */ CALL(x) */ y()",
      "val s = \"\"\"a\"b\"\"\" // CALL(x)\n",
    ],
    rust: [
      "/* a /* b */ CALL(x) */",
      "let s = r#\"a\"b\"#; // CALL(x)\n",
      "let c = '\"'; // CALL(x)\n",
    ],
    python: [
      "# -*- coding: utf-8 -*-\n# CALL(x)\n",
      "import codecs\nx = 1\ncoding = utf7  # CALL(x)\n",
      "# CALL(x)\n",
      "s = 'a#b' # CALL(x)\n",
      "s = \"\"\"a\"b\"\"\" # CALL(x)\n",
    ],
    ruby: [
      "# CALL(x)\ny",
      "a = 1 # CALL(x)\n",
    ],
    php: [
      "<?php // CALL(x)\n y();",
      "<?php # CALL(x)\n",
      "<?php /* CALL(x) */ ?>",
      "<p>it's</p> <?php /* CALL(x) */ ?>",
    ],
    javascript: [
      "x = (a) / 2;\n// CALL(x)\n",
      "a = <a>{/* CALL(x) */}</a>; // b\n",
      "// CALL(x)\n",
      "a = /[\"']/; /* CALL(x) */ b()",
      "s = `a // ${b /* CALL(x) */}`",
      "s = 'http://a'; // CALL(x)\n",
    ],
    typescript: [
      "const a: string = b; // CALL(x)\n",
    ],
  },
  kept: {
    c: [
      "/\\\n* \" */ s = \"/*\"; CALL(x); /* */",
      "s = R\"(\")\"; t = \"/*\"; CALL(x); /* */",
      "s = u8R\"(\")\"; t = \"/*\"; CALL(x); /* */",
      "// a \\\n/* \nCALL(x); // */",
      "s = \"/*\"; CALL(x); s = \"*/\";",
      "#if 0\nCALL(x);\n#endif",
      "// what??/\n/*\nCALL(x); // */",
      "/\\\n* \" */ CALL(x); /* \" */",
      "// a\rCALL(x);",
      "#include <a/*b>\nCALL(x);\n/* */",
      "#error don't\nCALL(x); // it's",
    ],
    cpp: [
      "s = R\"(\")\"; /* \" */ CALL(x);",
      "s = R\"(/*)\"; CALL(x); /* */",
      "s = u8R\"x(/*)x\"; CALL(x); /* */",
    ],
    go: [
      "s := `/*`; CALL(x); t := `*/`",
    ],
    java: [
      "/* \\u002a\\u002f CALL(x); /* */",
      "// \\u000a CALL(x);",
      "s = \"\\u0022 /*\"; CALL(x); /* */",
      "s = \"\"\"\n/*\n\"\"\"; CALL(x); /* */",
    ],
    csharp: [
      "s = @\"\\\"; CALL(x); s = @\"//\";",
      "s = @\"/*\"\"/*\"; CALL(x); /* */",
      "s = $\"{CALL(x)} // \";",
      "s = \"\"\"\"/*\"\"\"\"; CALL(x); /* */",
    ],
    kotlin: [
      "val s = \"${CALL(x)} // \"",
      "val s = \"\"\"/*\"\"\"; CALL(x) /* */",
    ],
    rust: [
      "let s = \"/*\"; CALL(x); /* */",
      "let s = r#\"\"/*\"#; CALL(x); /* */",
      "let s = cr#\"\"/*\"#; CALL(x); /* */",
    ],
    python: [
      "# coding: utf-7\n# a +AAo- CALL(x)\n",
      "#!/usr/bin/python\n# vim: set fileencoding=utf_7 :\n# CALL(x)\n",
      "s = '''\n# CALL(x)\n'''",
      "s = f'# {CALL(x)}'",
      "s = '#'; CALL(x)",
    ],
    ruby: [
      "y = f %(#); CALL(x)",
      "x = a /b; c = '/#'; CALL(x)",
      "s = \"# #{CALL(x)}\"",
      "s = <<~sql\n#{CALL(x)}\nsql\n",
      "s = <<~SQL\n  #{CALL(x)}\nSQL\n",
      "r = /#/; CALL(x)",
      "s = %q(#); CALL(x)",
      "s = ?#; CALL(x)",
      "x = a /2 ; '#'; CALL(x)",
      "s = <<~sql\n=begin\nsql\nCALL(x)\nt = <<~sql\n=end\nsql\n",
    ],
    php: [
      "<?php // a ?> <?php CALL(x);",
      "<p>/*</p> <?php CALL(x); /* */",
      "a // <?= CALL(x) ?>",
      "<? /* ?> <?php CALL(x); /* */",
      "<?php $s = '//'; CALL(x);",
      "<?php $s = <<<A\n/*\nA;\nCALL(x); /* */",
      "<?php $s = \"# {$a->CALL(x)}\";",
      "a /* b */ CALL(x)",
      "<?php #[CALL(x)]\nf();",
      "<?xml /* ?> <?php CALL(x); /* */",
    ],
    javascript: [
      "if (a) /b\\/*/.test(c); CALL(x); /* */",
      "a = <a>//{CALL(x)}</a>;\n",
      "a = <a b='c'>/*{CALL(x)}*/</a>;\n",
      "a = <a>it's //{CALL(x)}</a>;\n",
      "a = <T,>(x) => x;\nb = <a>//{CALL(x)}</a>;\n",
      "if (a) /[/*]/.test(b); CALL(x); /* */",
      "r = /[/*]/; CALL(x); /* */",
      "s = `${CALL(x)} // `",
      "s = '//'; CALL(x);",
      "// a\u2028CALL(x);",
      "<!-- /*\nCALL(x); /* */",
      "// a\rCALL(x);",
      "i++ / `/ ` ; CALL(x) ; ` /*`",
      "a.in /[/*]/ 2; CALL(x); /* */",
    ],
    typescript: [
      "f = <T>x;\nb = <a>//{CALL(x)}</a>;\n",
      "a! / `/ ` ; CALL(x) ; ` /*\n`; /* */",
      "s = `//`; CALL(x)",
    ],
  },
};

test("what stands in a comment is blank, each place and line kept, and what only looks like one is not", () => {
  for (const [what, of] of Object.entries(COMMENTS)) {
    for (const [lang, texts] of Object.entries(of)) {
      for (const text of texts) {
        const code = withoutComments(text, lang);
        assert.equal(code.includes("CALL(x)"), what === "kept", `${lang}: ${JSON.stringify(text)} gives ${JSON.stringify(code)}`);
        assert.equal(code.length, text.length, text);
        assert.deepEqual([...code.matchAll(/\r?\n/g)].map((m) => m.index), [...text.matchAll(/\r?\n/g)].map((m) => m.index), text);
      }
    }
  }
});

// A sign that starts a comment, in each kind of string, template and regular expression a language has: ~~ is where it
// stands, with CALL(x) in code after it.
const QUOTED = {
  c: ['s = "~~";', "c = '~~';", 's = "\\"~~";', 's = L"~~";', 's = "a" "~~";', 's = "a\\\n~~";'],
  cpp: ['s = "~~";', "c = '~~';", 's = R"(~~)";', 's = R"x(")~~)x";', "n = 1'000; s = \"~~\";"],
  go: ['s := "~~";', "s := `~~`;", 's := `\\`; t := "~~";', "r := '\"'; s := \"~~\";", "s := `a\n~~`;"],
  java: ['s = "~~";', "c = '~~';", 's = """\n~~\n""";', 's = """\n\\"""~~""";', "c = '\"'; s = \"~~\";"],
  csharp: ['s = "~~";', "c = '~~';", 's = @"\\~~";', 's = @"a""~~";', 's = $"{a}~~";', 's = $@"\\{a}~~";', 's = """a"~~""";'],
  kotlin: ['s = "~~";', "c = '~~';", 's = """a"~~""";', 's = "${a}~~";', 's = "${"~~"}";'],
  rust: ['s = "~~";', 's = r"\\~~";', 's = r#"a"~~"#;', 's = b"~~";', "c = '\"'; s = \"~~\";", "fn a<'a>() {}; s = \"~~\";"],
  python: ['s = "~~";', "s = '~~';", 's = """a"~~""";', "s = '''a\n~~''';", 's = r"\\~~";', 's = f"{a}~~";', "s = 'a' \"~~\";"],
  ruby: ['s = "~~";', "s = '~~';", 's = "#{a}~~";', "s = %q(~~);", "s = %w[~~ a];", "r = /~~/;", "r = %r{~~};", "s = `~~`;", "s = <<A\n~~\nA\n", "s = <<~'A'\n  ~~\n  A\n", "x = b.split /~~/;"],
  php: ["<?php $s = '~~';", '<?php $s = "~~";', '<?php $s = "{$a}~~";', "<?php $s = `~~`;", "<?php $s = <<<A\n~~\nA;\n", "<?php $s = <<<'A'\n~~\nA;\n", "<?php $s = '\\\\'; $t = '~~';"],
  javascript: ["s = '~~';", 's = "~~";', "s = `~~`;", "s = `${a}~~`;", "s = `${`~~`}`;", "r = /a[/~~]/;", "s = a ? /[~~/]/ : b;", "f(/[~~]/g);", "r = b || /[~~]/;"],
  typescript: ["s = '~~';", 's = "~~";', "s = `a\n~~`;", "r = /[~~]/ as R;", "r = a!.replace(/[~~]/g, '');", "const a: A<B> = '~~';"],
};
const SIGNS = { python: ["#"], ruby: ["#", "# "], php: ["//", "/*", "#"] };

test("a sign of a comment in a string, a template or a regular expression starts none, in each language", () => {
  for (const [lang, forms] of Object.entries(QUOTED)) {
    for (const form of forms) {
      for (const sign of SIGNS[lang] || ["//", "/*"]) {
        // With a comment further on, so that one that starts where it should not is seen to end.
        for (const after of [" CALL(x)\n", sign === "/*" ? " CALL(x); /* b */\n" : ` CALL(x) ${sign} b\n`]) {
          const text = form.replaceAll("~~", () => sign) + after;
          const code = withoutComments(text, lang);
          assert.ok(code.includes("CALL(x)"), `${lang}: ${JSON.stringify(text)} gives ${JSON.stringify(code)}`);
        }
      }
    }
  }
  assert.deepEqual(Object.keys(QUOTED).sort(), Object.keys(COMMENTS.blank).sort(), "each language with comments that are blanked");
});

test("a text whose comments cannot be told is given back as it is", () => {
  const text = "// CALL(x)\n";
  assert.equal(withoutComments(text, "cobol"), text, "a language it does not read");
  assert.equal(withoutComments(`${text}s = "a;\n`, "c"), `${text}s = "a;\n`, "a string with no end");
  assert.equal(withoutComments(`${text}/* a\n`, "java"), `${text}/* a\n`, "a comment with no end");
  const large = text + "x;\n".repeat(700_000);
  assert.equal(withoutComments(large, "c"), large, "one too large to read");
  assert.equal(withoutComments("a page // CALL(x)\n", "php"), "a page // CALL(x)\n", "one with no PHP in it");
});
