#!/bin/sh
# The sandbox image's entrypoint: copies the read-only project into memory and runs the gate there.
#
#   entrypoint.sh <project> [task-file] [gate options]
#
# The project is mounted read-only, and the gate's checks write: terraform init, go build and the
# project's own tests leave files behind. So the gate judges a copy in /work, a tmpfs, and what the
# checks write is gone with the container. .git is copied too, since the gate reads git state.
#
# A copy that fails exits 96, which is none of the gate's codes, so wolfproof sandbox reports a run
# that did not happen and never a verdict. WORK and GATE are for the tests of this script.
set -eu
work="${WORK:-/work}"
gate="${GATE:-/opt/wolfproof/bin/validate.mjs}"
if [ "$#" -lt 1 ]; then
  echo "sandbox: the entrypoint was given no project" >&2
  exit 96
fi
src="$1"
shift
mkdir -p "${HOME:?}"
# The gate builds Go with the image's go here, since there is no Docker (lib/gate-core.mjs).
export WOLFPROOF_SANDBOX=1
# Each entry of the project, dotfiles included, and not "$src/." onto "$work": that also sets the
# times of $work itself, the tmpfs's root, which belongs to root, and the copy failed as uid 10001.
if ! err="$(find "$src" -mindepth 1 -maxdepth 1 -exec sh -c 'cp -R -p "$@" "$0/"' "$work" {} + 2>&1)"; then
  printf 'sandbox: copying the project into the container failed: %s\n' "$(printf '%s' "$err" | tail -c 400)" >&2
  exit 96
fi
exec node "$gate" "$work" "$@"
