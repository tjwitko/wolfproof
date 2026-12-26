#!/bin/sh
# The sandbox image's entrypoint: copies the read-only project into memory and runs the gate there.
#
#   entrypoint.sh <project> [task-file] [gate options]
#
# The project is mounted read-only, and the gate's checks write: terraform init, go build and the
# project's own tests leave files behind. So the gate judges a copy in $SANDBOX_WORK, a tmpfs, and what
# the checks write is gone with the container. .git is copied too, since the gate reads git state.
#
# The gate is given $SANDBOX_LIMIT_S seconds, a little more than `wolfproof sandbox` gives the run: a
# command that was itself killed cannot stop its container, and this ends it. `timeout` takes this
# script's place as the container's first process, which nothing in the container can kill or suspend
# with a signal, and it passes on the signals it is sent. When it ends, everything in the container does.
#
# A copy that fails exits 96, which is none of the gate's codes, so wolfproof sandbox reports a run
# that did not happen and never a verdict. GATE, SANDBOX_ETC and SANDBOX_ACCOUNTS are for the tests of
# this script.
set -eu
work="${SANDBOX_WORK:-/work}"
limit="${SANDBOX_LIMIT_S:-3660}"
etc="${SANDBOX_ETC:-/etc}"
accounts="${SANDBOX_ACCOUNTS:-/run/wolfproof}"
gate="${GATE:-/opt/wolfproof/bin/validate.mjs}"
if [ "$#" -lt 1 ]; then
  echo "sandbox: the entrypoint was given no project" >&2
  exit 96
fi
src="$1"
shift
mkdir -p "${HOME:?}"
# The gate builds Go with the image's go here, since there is no Docker. It asks for the file the
# Dockerfile puts in the image as well (lib/gate-core.mjs, SANDBOX_MARKER).
export WOLFPROOF_SANDBOX=1
# An account for the user this runs as, whatever its ID (sandbox/Dockerfile links /etc/passwd and
# /etc/group here). First in each file, so it is the one found where the image has that ID too.
if ! err="$({
  { echo "sandbox:x:$(id -u):$(id -g):sandbox:$HOME:/bin/sh"; cat "$etc/passwd.image"; } > "$accounts/passwd" &&
  { echo "sandbox:x:$(id -g):"; cat "$etc/group.image"; } > "$accounts/group"
} 2>&1)"; then
  printf 'sandbox: the container has no account for its user: %s\n' "$(printf '%s\n' "$err" | head -n 1)" >&2
  exit 96
fi
export USER=sandbox LOGNAME=sandbox
# This script's own, and not the project's code's to read.
unset SANDBOX_WORK SANDBOX_LIMIT_S SANDBOX_ETC SANDBOX_ACCOUNTS GATE
# Each entry of the project, dotfiles included, and not "$src/." onto "$work": that also sets the
# times of $work itself, the tmpfs's root, which belongs to root where the mount names no owner, and the
# copy then failed. What is said is the first of what could not be copied, one line, with how many more.
if ! err="$(find "$src" -mindepth 1 -maxdepth 1 -exec sh -c 'cp -R -p "$@" "$0/"' "$work" {} + 2>&1)"; then
  printf 'sandbox: copying the project into the container failed: %s\n' "$(printf '%s\n' "$err" | awk 'NR == 1 { first = $0 } END { more = NR > 1 ? "(and " NR - 1 " more) " : ""; print more substr(first, 1, 1500) }')" >&2
  exit 96
fi
exec timeout -s KILL "$limit" node "$gate" "$work" "$@"
