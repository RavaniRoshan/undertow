#!/bin/sh
# Demo fixture: spawns a child, reads a valid dependency, fails on a missing
# config, and exits with the child's status.
set -u
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec "$here/build-helper.sh" \
  --config "$here/missing-config.toml" \
  --dep "$here/valid-dependency.txt"
