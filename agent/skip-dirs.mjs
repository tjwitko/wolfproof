// One definition of "directories that are not the project's own code", for every walk in this
// repo's agent loop.
//
// `.external_modules` is the entry that matters and the reason this file exists. Checkov puts
// modules downloaded with --download-external-modules there, inside the project rather than beside
// it, and it was missing from five separate walks across this workspace — each found only when it
// caused a different failure: a scan whose every finding came from third-party code, a gate that
// discovered 2,499 Terraform roots and ran init against all of them, a commit that could not be
// made, a run killed by a 143,066-token request, and a lockfile probe that reported an unlocked
// project as locked.
//
// terraform-guard-mcp, identity-guard-mcp and the pre-commit validator kept outside this repository
// have their own copies on purpose: importing a constant across optional sibling repos would put a
// load-order risk inside a security control. identity-guard-mcp's list was the one walk still
// missing `.external_modules`, so its workload-identity scan read a downloaded module's example
// manifests as the project's own; its tests now pin it to hold every entry here. If you add an
// entry here, add it to each of them too.
export const SKIP_DIRS = new Set([
  ".git",
  ".terraform",
  ".external_modules",
  "node_modules",
  "__pycache__",
  ".venv",
  "venv",
  "dist",
  "build",
]);

// A directory `go build ./...` and `go test ./...` do not enter, or a file they do not read:
// testdata, vendor, and a name that starts with . or _. gopls and analysis tools keep whole modules
// of golden fixtures under testdata, some meant to fail. The build check and the tests check both
// judge Go by this.
export function outsideGoTree(name) {
  return name === "testdata" || name === "vendor" || name.startsWith(".") || name.startsWith("_");
}
