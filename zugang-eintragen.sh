#!/usr/bin/env bash
# Fragt die Cookidoo-Zugangsdaten ab und schreibt sie in die .env, ohne sie anzuzeigen.
set -euo pipefail
f="$HOME/tools/mcp-cookidoo/.env"
read -rp "Cookidoo-E-Mail: " mail
read -rsp "Cookidoo-Passwort (bleibt unsichtbar): " pw; echo
quote() { local v=${1//\\/\\\\}; v=${v//\'/\\\'}; printf "'%s'" "$v"; }
tmp=$(mktemp "$f.XXXXXX")
chmod 600 "$tmp"
grep -v -e '^COOKIDOO_EMAIL=' -e '^COOKIDOO_PASSWORD=' "$f" > "$tmp" || true
printf 'COOKIDOO_EMAIL=%s\nCOOKIDOO_PASSWORD=%s\n' "$(quote "$mail")" "$(quote "$pw")" >> "$tmp"
mv "$tmp" "$f"
echo "Gespeichert. Starte jetzt eine neue Claude- oder Codex-Session auf dem ax42."
