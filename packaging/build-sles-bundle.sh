#!/bin/sh
# Build a self-contained Python 3.12 bundle (.tar.gz) and RPM inside a SLES 15 container.
set -eu

VERSION="${1:?Usage: build-sles-bundle.sh <version>}"
RPM_VERSION=$(printf '%s' "$VERSION" | tr '-' '~')

zypper --non-interactive install --no-recommends \
  curl tar gzip rpm-build findutils

curl -LsSf https://astral.sh/uv/install.sh | sh
export PATH="/root/.local/bin:$PATH"

uv python install 3.12
PY_BIN=$(uv python find --managed-python 3.12)
PY_HOME=$(dirname "$(dirname "$PY_BIN")")
PY_VER=$("$PY_BIN" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')

BUNDLE_STAGE=/tmp/bundle
BUNDLE_ROOT="$BUNDLE_STAGE/victor"
rm -rf "$BUNDLE_STAGE" /out
mkdir -p "$BUNDLE_ROOT/bin" /out

cp -a "$PY_HOME" "$BUNDLE_ROOT/python"
uv venv --no-project --python "$BUNDLE_ROOT/python/bin/python${PY_VER}" "$BUNDLE_ROOT/venv"
uv pip install --no-cache --python "$BUNDLE_ROOT/venv/bin/python" /work/dist/victor-*.whl

rm -f "$BUNDLE_ROOT/venv/bin/python" "$BUNDLE_ROOT/venv/bin/python3" "$BUNDLE_ROOT/venv/bin/python${PY_VER}"
ln -s "../../python/bin/python${PY_VER}" "$BUNDLE_ROOT/venv/bin/python${PY_VER}"
ln -s "python${PY_VER}" "$BUNDLE_ROOT/venv/bin/python3"
ln -s "python${PY_VER}" "$BUNDLE_ROOT/venv/bin/python"

cat << EOF > "$BUNDLE_ROOT/bin/victor"
#!/bin/sh
set -eu
SCRIPT_PATH=\$(readlink -f "\$0")
BIN_DIR=\$(dirname "\$SCRIPT_PATH")
BASE_DIR=\$(dirname "\$BIN_DIR")
export PYTHONHOME="\$BASE_DIR/python"
export PYTHONPATH="\$BASE_DIR/venv/lib/python${PY_VER}/site-packages\${PYTHONPATH:+:\$PYTHONPATH}"
exec "\$BASE_DIR/python/bin/python${PY_VER}" -c 'import sys; from victor.cli import app; sys.argv[0] = "victor"; sys.exit(app())' "\$@"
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
  --define "bundle_dir ${BUNDLE_ROOT}" \
  --define "sudoers_file /work/packaging/victor.sudoers" \
  --define "_rpmdir /tmp/rpms" \
  /work/packaging/victor.spec

cp /tmp/rpms/*/*.rpm /out/

# Verify clean RPM install (no --nodeps) and symlink execution on SLES 15.
rpm -ivh /out/*.rpm
/usr/bin/victor version
