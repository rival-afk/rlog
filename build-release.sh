#!/bin/sh
# Сборка релиза локально: ./build-release.sh 1.0.0
set -eu
VER="${1:-1.0.0}"
V="v$VER"
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
OUT="$ROOT/releases/$V.tmp"
rm -rf "$OUT"
mkdir -p "$OUT"

for target in linux/amd64 linux/arm64 linux/arm darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  os=${target%/*}; arch=${target#*/}
  name="rlog-$os-$arch"
  [ "$os" = windows ] && name="$name.exe"
  echo "build $name"
  (cd "$ROOT" && CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" \
    go build -trimpath -ldflags="-s -w -X main.version=$V" -o "$OUT/$name" .)
done

cd "$OUT"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum rlog-* > SHA256SUMS
else
  shasum -a 256 rlog-* > SHA256SUMS
fi
VER="$V" python3 - <<'PY'
import datetime, hashlib, json, os
v = os.environ['VER']
sums = {}
for line in open('SHA256SUMS'):
    p = line.split()
    if len(p) >= 2:
        sums[p[-1].lstrip('*')] = p[0]
base = 'https://github.com/rival-afk/rlog/releases/download/' + v
files = []
for name in sorted(os.listdir('.')):
    if not name.startswith('rlog-'):
        continue
    stem = name.split('.')[0][len('rlog-'):]
    osname, arch = stem.split('-', 1)
    files.append({
        'os': osname,
        'arch': arch,
        'url': f'{base}/{name}',
        'sha256': sums.get(name, ''),
        'size': os.path.getsize(name),
    })
manifest = {
    'version': v,
    'released_at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
    'endpoint': 'https://log.rival-afk.com',
    'files': files,
}
with open('version.json', 'w') as f:
    json.dump(manifest, f, indent=2)
    f.write('\n')
print('manifest:', v, len(files), 'files')
PY
cd "$ROOT/releases"
rm -rf "$V"
mv "$V.tmp" "$V"
ln -sfn "$V" current
printf '%s\n' "$V" > VERSION.tmp
mv VERSION.tmp VERSION
echo "release $V ready: $ROOT/releases/$V"
