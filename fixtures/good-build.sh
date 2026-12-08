#!/bin/sh
# Same shape as broken-build.sh, but every required file exists.
set -u
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec "$here/build-helper.sh" \
  --config "$here/present-config.toml" \
  --dep "$here/valid-dependency.txt"
