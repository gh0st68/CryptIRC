#!/bin/bash
# CryptIRC live test matrix (see scripts/run-matrix.mjs for the options).
# Example: scripts/run-matrix.sh -w ~/src/cryptirc-r4 --web …/cryptirc --core …/irc_core -s unreal-link,ergo,inspircd
exec node "$(dirname "$(readlink -f "$0")")/run-matrix.mjs" "$@"
