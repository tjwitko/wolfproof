// What a scan says after the reason.
const AFTER = " May be missed: ";
const COUNT = /(?<= Reason: semgrep stopped reading )[1-9]\d*(?= function\(s\) in it early \()/;

const textOf = (known) => (typeof known === "string" ? known : known.line);

/** Whether `line` is the one the manifest means by `known`. */
function isKnown(line, known) {
  if (typeof known === "string") return line.startsWith(known);
  const at = known.countMayVary === true && COUNT.exec(known.line);
  if (!at) throw new Error(`calibration: no count that may vary in ${JSON.stringify(known)}`);
  const [before, after] = [known.line.slice(0, at.index), known.line.slice(at.index + at[0].length)];
  const said = line.startsWith(before) && /^[1-9]\d*/.exec(line.slice(before.length))?.[0];
  if (!said) return false;
  const rest = line.slice(before.length + said.length);
  return rest === after || rest.startsWith(after + AFTER);
}

/**
 * The lines of a scan about what it could not check, against those the manifest says to expect of that
 * app: `expected` holds the start of each, with the file and the whole reason in it. An app can have a
 * file Semgrep does not get through, and that is no reason to stop measuring the rest of it.
 *
 * How many functions Semgrep stops reading in a file can differ from run to run. Where that was seen and
 * accepted for a line, it is `{ "countMayVary": true, "line": … }`, and any count from 1 is that line. Every
 * other word is still held to, and so is the count of a line that does not say this.
 *
 * `other` are the lines nobody expected, another reason for the same file among them, and `gone` what
 * was expected and not said. Each expected line stands for one line.
 */
export function notChecked(lines = [], expected = []) {
  const gone = [...expected];
  const other = lines.filter((line) => {
    const i = gone.findIndex((known) => isKnown(line, known));
    if (i >= 0) gone.splice(i, 1);
    return i < 0;
  });
  return { other, gone: gone.map(textOf) };
}

/**
 * What is printed of the lines that were expected: each whole, as this run said it. What is not compared, the
 * count that may vary and what follows the reason, is there for whoever reads the log.
 */
export const asSaid = (app, lines) => [`  as expected, not all checked in ${app}:`, ...lines.map((line) => `      ${line}`)].join("\n");
