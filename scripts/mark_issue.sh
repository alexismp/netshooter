#!/usr/bin/env bash
set -euo pipefail
NOTE="${*:-Google Meet connectivity warning}"
/Users/alexismp/dev/netshooter/.venv/bin/netshooter mark-issue --category meet_glitch "$NOTE"
