// A directory to start a tool in that no project controls: the root of the file system Node runs
// from. A tool started in a project's directory reads what that directory holds (Python puts it first
// on its import path, and other tools read their configuration from it). The gate starts its tool
// probes and the Python syntax check here, and passes them absolute paths.

import path from "path";

export const OUTSIDE_PROJECT = path.parse(process.execPath).root;
