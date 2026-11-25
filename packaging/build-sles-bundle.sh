#!/bin/sh
# Build a self-contained Python 3.12 bundle (.tar.gz) and RPM inside a SLES 15 container.
set -eu

VERSION="${1:?Usage: build-sles-bundle.sh <version> [rpm_release]}"
RPM_RELEASE="${2:-1}"
RPM_VERSION=$(printf '%s' "$VERSION" | tr '-' '~')

UV_VERSION="0.13.9"
UV_SHA256="a7fbaff2b9a271d85c1bdb540941090fd1ce011797b4abeb48e4dcd39c2471d5"
UV_TGZ="uv-x86_64-unknown-linux-gnu.tar.gz"

# Disable container-suseconnect SCC service plugin and install build tools only
# if missing (allows pre-built builder images to skip zypper/uv downloads).
if ! command -v curl >/dev/null 2>&1 \
  || ! command -v tar >/dev/null 2>&1 \
  || ! command -v gzip >/dev/null 2>&1 \
  || ! command -v rpmbuild >/dev/null 2>&1 \
  || ! command -v sha256sum >/dev/null 2>&1; then
  rm -f /usr/lib/zypp/plugins/services/container-suseconnect*
  rc=0
  zypper --non-interactive install --no-recommends \
    curl tar gzip rpm-build findutils || rc=$?
  if [ "$rc" -ne 0 ] && [ "$rc" -ne 106 ]; then
    exit "$rc"
  fi
fi
command -v curl tar gzip rpmbuild sha256sum >/dev/null

if command -v uv >/dev/null 2>&1; then
  UV_BIN=$(command -v uv)
else
  curl -fsSL "https://github.com/astral-sh/uv/releases/download/${UV_VERSION}/${UV_TGZ}" -o "/tmp/${UV_TGZ}"
  printf '%s  %s\n' "$UV_SHA256" "/tmp/${UV_TGZ}" | sha256sum -c -
  tar -xzf "/tmp/${UV_TGZ}" -C /tmp
  UV_BIN="/tmp/uv-x86_64-unknown-linux-gnu/uv"
  rm -f "/tmp/${UV_TGZ}"
fi

if ! "$UV_BIN" python find --managed-python 3.12 >/dev/null 2>&1; then
  "$UV_BIN" python install 3.12
fi
PY_BIN=$("$UV_BIN" python find --managed-python 3.12)
PY_HOME=$(dirname "$(dirname "$PY_BIN")")
PY_VER=$("$PY_BIN" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')

BUNDLE_STAGE=/tmp/bundle
BUNDLE_ROOT="$BUNDLE_STAGE/victor"
rm -rf "$BUNDLE_STAGE" /out
mkdir -p "$BUNDLE_ROOT/bin" /out

cp -a "$PY_HOME" "$BUNDLE_ROOT/python"
"$UV_BIN" venv --no-project --python "$BUNDLE_ROOT/python/bin/python${PY_VER}" "$BUNDLE_ROOT/venv"
"$UV_BIN" pip install --no-cache --python "$BUNDLE_ROOT/venv/bin/python" /work/dist/victor-*.whl

rm -f "$BUNDLE_ROOT/venv/bin/python" "$BUNDLE_ROOT/venv/bin/python3" "$BUNDLE_ROOT/venv/bin/python${PY_VER}"
ln -s "../../python/bin/python${PY_VER}" "$BUNDLE_ROOT/venv/bin/python${PY_VER}"
ln -s "python${PY_VER}" "$BUNDLE_ROOT/venv/bin/python3"
ln -s "python${PY_VER}" "$BUNDLE_ROOT/venv/bin/python"

# Use `python -I` + `site.addsitedir` instead of exporting PYTHONHOME/PYTHONPATH so
# child tools (git, ssh, ProxyCommand scripts, nmap, docker) inherit a clean env (X2, R2).
cat << EOF > "$BUNDLE_ROOT/bin/victor"
#!/bin/sh
set -eu
SCRIPT_PATH=\$(readlink -f "\$0")
BIN_DIR=\$(dirname "\$SCRIPT_PATH")
BASE_DIR=\$(dirname "\$BIN_DIR")
exec "\$BASE_DIR/python/bin/python${PY_VER}" -I -c 'import site, sys; site.addsitedir(sys.argv.pop(1)); sys.argv[0] = "victor"; from victor.cli import app; sys.exit(app())' "\$BASE_DIR/venv/lib/python${PY_VER}/site-packages" "\$@"
EOF
chmod 0755 "$BUNDLE_ROOT/bin/victor"

# Smoke-test from a relocated directory before packaging.
mkdir -p /tmp/reloc-test
cp -a "$BUNDLE_ROOT" /tmp/reloc-test/victor
/tmp/reloc-test/victor/bin/victor version
rm -rf /tmp/reloc-test

tar -C "$BUNDLE_STAGE" -czf "/out/victor-${VERSION}-linux-x86_64.tar.gz" victor

rm -rf /tmp/rpms
mkdir -p /tmp/rpms
rpmbuild -bb \
  --define "victor_version ${RPM_VERSION}" \
  --define "victor_release ${RPM_RELEASE}" \
  --define "bundle_dir ${BUNDLE_ROOT}" \
  --define "sudoers_file /work/packaging/victor.sudoers" \
  --define "license_file /work/LICENSE" \
  --define "_rpmdir /tmp/rpms" \
  /work/packaging/victor.spec

cp /tmp/rpms/*/*.rpm /out/

# Verify clean RPM install (no --nodeps) and symlink execution on SLES 15.
rpm -ivh /out/*.rpm
/usr/bin/victor version
