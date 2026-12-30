/**
 * The lines of a scan about what it could not check, against those the manifest says to expect of that
 * app: `expected` holds the start of each, with the file and the whole reason in it. An app can have a
 * file Semgrep does not get through, and that is no reason to stop measuring the rest of it.
 *
 * `other` are the lines nobody expected, another reason for the same file among them, and `gone` what
 * was expected and not said. Each expected line stands for one line.
 */
export function notChecked(lines = [], expected = []) {
  const gone = [...expected];
  const other = lines.filter((line) => {
    const i = gone.findIndex((start) => line.startsWith(start));
    if (i >= 0) gone.splice(i, 1);
    return i < 0;
  });
  return { other, gone };
}
