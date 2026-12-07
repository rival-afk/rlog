#!/bin/sh
# Полный релиз: локальная сборка -> GitHub Releases -> манифест на VPS.
#   ./publish-release.sh 1.0.2
set -eu
VER="${1:?usage: publish-release.sh 1.2.3}"
V="v$VER"
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$ROOT"

./build-release.sh "$VER"
R="$ROOT/releases/$V"

git tag -a "$V" -m "rlog $V" 2>/dev/null || true
git push origin "$V" >/dev/null 2>&1 || true

if ! gh release view "$V" >/dev/null 2>&1; then
  gh release create "$V" "$R"/rlog-* "$R"/SHA256SUMS \
    --title "rlog $V" \
    --notes "Установка: curl -fsSL https://log.rival-afk.com/install.sh | sh"
fi

rsh vps "mkdir -p /opt/rival-logs/releases/$V"
rsh push vps "$R/version.json" "/opt/rival-logs/releases/$V/version.json"
rsh push vps "$R/SHA256SUMS" "/opt/rival-logs/releases/$V/SHA256SUMS"
rsh vps "cd /opt/rival-logs/releases && chmod 644 $V/version.json $V/SHA256SUMS && ln -sfn $V current && printf '$V\\n' > VERSION"

echo "rlog $V опубликован: https://github.com/rival-afk/rlog/releases/tag/$V"
