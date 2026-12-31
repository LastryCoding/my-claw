#!/usr/bin/env bash
# Single host, local Docker daemon. This file never fetches a release or changes host networking.
# This wrapper never sources the state or the project environment.
set -eu
set +x
umask 077
case "$(uname -s)" in
  Linux) python=python3 ;;
  MINGW*|MSYS*) export MSYS_NO_PATHCONV=1; python=python ;;
  *) echo "Linux required. Git Bash with Docker Desktop is supported for local smoke tests." >&2; exit 1 ;;
esac
command -v "$python" >/dev/null || { echo "Python 3 required." >&2; exit 1; }
cd "$(dirname "$0")"
exec "$python" -I -B -X utf8 install.py "$@"
