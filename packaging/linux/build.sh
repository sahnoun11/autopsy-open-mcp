#!/usr/bin/env bash
# Packs dist/autopsy-open-mcp (made by PyInstaller) as .deb and .rpm. Needs dpkg-deb and rpmbuild.
# Usage: packaging/linux/build.sh amd64|arm64
set -euo pipefail

cd "$(dirname "$0")/../.."
arch="$1"
case "$arch" in
  amd64) rpm_arch=x86_64 ;;
  arm64) rpm_arch=aarch64 ;;
  *) echo "Unknown architecture: $arch" >&2; exit 1 ;;
esac
name=autopsy-open-mcp
version="$(sed -n 's/^__version__ = "\(.*\)"$/\1/p' src/autopsy_open_mcp/__init__.py)"
test -n "$version"
test -x "dist/$name/$name"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
root="$work/root"
install -d "$root/opt" "$root/usr/bin"
cp -a "dist/$name" "$root/opt/$name"
chmod -R u=rwX,go=rX "$root/opt/$name"
ln -s "/opt/$name/$name" "$root/usr/bin/$name"
install -Dm644 packaging/linux/$name.desktop "$root/usr/share/applications/$name.desktop"
install -Dm644 src/autopsy_open_mcp/assets/logo.png "$root/usr/share/icons/hicolor/512x512/apps/$name.png"
install -Dm644 LICENSE "$root/usr/share/doc/$name/copyright"

summary="Connect AI apps to Autopsy forensic cases"
description="Desktop app and MCP server that give AI apps read-only access to Autopsy cases."

# --- .deb ---
cp -a "$root" "$work/deb"
install -d "$work/deb/DEBIAN"
cat > "$work/deb/DEBIAN/control" <<EOF
Package: $name
Version: $version
Architecture: $arch
Maintainer: autopsy-open-mcp contributors <noreply@github.com>
Installed-Size: $(du -sk "$root" | cut -f1)
Depends: libc6 (>= 2.28), libx11-6
Section: utils
Priority: optional
Description: $summary
 $description
EOF
dpkg-deb --root-owner-group -Zxz --build "$work/deb" "dist/${name}_${version}_${arch}.deb"

# --- .rpm ---
cat > "$work/$name.spec" <<EOF
Name: $name
Version: $version
Release: 1
Summary: $summary
License: Apache-2.0
Requires: glibc >= 2.28, libX11
AutoReqProv: no
%global __os_install_post %{nil}
%global debug_package %{nil}
%global _build_id_links none
%description
$description
%install
cp -a "$root/." "%{buildroot}/"
%files
/opt/$name
/usr/bin/$name
/usr/share/applications/$name.desktop
/usr/share/icons/hicolor/512x512/apps/$name.png
/usr/share/doc/$name
EOF
rpmbuild -bb --target "$rpm_arch" --define "_topdir $work/rpm" --define "_binary_payload w6.xzdio" "$work/$name.spec"
cp "$work"/rpm/RPMS/"$rpm_arch"/*.rpm dist/
ls -l dist
