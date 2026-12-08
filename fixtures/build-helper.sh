#!/bin/sh
# Child process used by both build fixtures.
config=
dep=
while [ "$#" -gt 0 ]; do
  case "$1" in
    --config) config=$2; shift 2 ;;
    --dep) dep=$2; shift 2 ;;
    *) shift ;;
  esac
done

if [ -n "$dep" ]; then
  # A valid dependency read: observed success, not a finding.
  cat "$dep" >/dev/null || exit 3
fi

if [ -n "$config" ] && [ ! -r "$config" ]; then
  # Attempted open of the missing config: ENOENT.
  cat "$config" 2>/dev/null
  echo "build-helper: required config missing: $config" >&2
  exit 2
fi

# Outside the workspace, so the default profile hashes it.
cat /etc/hostname >/dev/null 2>&1 || true

echo "build-helper: ok"
exit 0
