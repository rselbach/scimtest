#!/usr/bin/env bash
# Package the Linux desktop executable as an RPM package.

set -euo pipefail

top_dir=""
readonly ICON_SIZES=(16 32 48 64 128 256 512)

usage() {
  echo "usage: $0 BINARY OUTPUT_RPM VERSION ARCHITECTURE [RELEASE_NOTES]" >&2
}

cleanup() {
  if [[ -n "${top_dir:-}" ]]; then
    rm -rf "${top_dir}"
  fi
}

main() {
  if (( $# < 4 || $# > 5 )); then
    usage
    return 2
  fi

  local binary_path="$1"
  local output_path="$2"
  local version="$3"
  local architecture="$4"
  local release_notes_path="${5:-}"
  local project_root
  local rpm_arch
  local rpm_path
  local rpm_version
  local script_dir
  local size
  local install_icons=""
  local file_icons=""
  local install_notes=""
  local file_notes=""
  local -a requires=(
    "ca-certificates"
    "hicolor-icon-theme"
    "fontconfig"
    "libxcb"
    "libxkbcommon"
    "libxkbcommon-x11"
    "libwayland-client.so.0()(64bit)"
    "vulkan-loader"
    "libX11.so.6()(64bit)"
    "libX11-xcb.so.1()(64bit)"
    "libXcursor.so.1()(64bit)"
    "libXi.so.6()(64bit)"
    "xdg-utils"
  )
  local dependencies=""
  local dep
  local -a rpm_paths=()

  script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  project_root="$(cd "${script_dir}/../.." && pwd)"
  binary_path="$(realpath "${binary_path}")"
  output_path="$(realpath -m "${output_path}")"

  if [[ ! -x "${binary_path}" ]]; then
    echo "desktop executable missing or not executable: ${binary_path}" >&2
    return 1
  fi
  case "${architecture}" in
    amd64) rpm_arch="x86_64" ;;
    arm64) rpm_arch="aarch64" ;;
    *)
      echo "unsupported RPM architecture: ${architecture}" >&2
      return 1
      ;;
  esac

  rpm_version="${version//-/~}"
  if [[ ! "${rpm_version}" =~ ^[[:alnum:].+~]+$ ]]; then
    echo "invalid RPM package version: ${version}" >&2
    return 1
  fi
  if [[ ! -d "$(dirname "${output_path}")" ]]; then
    echo "output directory does not exist: $(dirname "${output_path}")" >&2
    return 1
  fi
  if [[ -e "${output_path}" ]]; then
    echo "output package already exists: ${output_path}" >&2
    return 1
  fi
  if [[ -n "${release_notes_path}" ]]; then
    release_notes_path="$(realpath "${release_notes_path}")"
    if [[ ! -s "${release_notes_path}" ]]; then
      echo "release notes missing or empty: ${release_notes_path}" >&2
      return 1
    fi
  fi
  for size in "${ICON_SIZES[@]}"; do
    if [[ ! -f "${script_dir}/icons/${size}x${size}.png" ]]; then
      echo "missing icon asset: ${script_dir}/icons/${size}x${size}.png" >&2
      return 1
    fi
  done
  if ! command -v rpmbuild >/dev/null; then
    echo "rpmbuild is required to build the RPM package" >&2
    return 1
  fi

  for dep in "${requires[@]}"; do
    dependencies+="Requires: ${dep}"$'\n'
  done

  top_dir="$(mktemp -d)"
  trap cleanup EXIT
  install -d "${top_dir}/BUILD" "${top_dir}/BUILDROOT" \
    "${top_dir}/RPMS" "${top_dir}/SOURCES" "${top_dir}/SPECS" \
    "${top_dir}/SRPMS"

  install -m 0755 "${binary_path}" "${top_dir}/SOURCES/scimtest-desktop"
  install -m 0644 "${script_dir}/com.rselbach.scimtest.desktop" \
    "${top_dir}/SOURCES/com.rselbach.scimtest.desktop"
  install -m 0644 "${project_root}/LICENSE" "${top_dir}/SOURCES/LICENSE"
  printf 'rpm\n' >"${top_dir}/SOURCES/package-kind"
  chmod 0644 "${top_dir}/SOURCES/package-kind"

  for size in "${ICON_SIZES[@]}"; do
    install -m 0644 "${script_dir}/icons/${size}x${size}.png" \
      "${top_dir}/SOURCES/icon-${size}x${size}.png"
    install_icons+="install -Dpm0644 \"%{_sourcedir}/icon-${size}x${size}.png\" \\"$'\n'
    install_icons+="  \"%{buildroot}/usr/share/icons/hicolor/${size}x${size}/apps/com.rselbach.scimtest.png\""$'\n'
    file_icons+="/usr/share/icons/hicolor/${size}x${size}/apps/com.rselbach.scimtest.png"$'\n'
  done

  if [[ -n "${release_notes_path}" ]]; then
    install -m 0644 "${release_notes_path}" \
      "${top_dir}/SOURCES/ReleaseNotes.md"
    install_notes=$'install -Dpm0644 "%{_sourcedir}/ReleaseNotes.md" \\\n'
    install_notes+=$'  "%{buildroot}/usr/share/scimtest-desktop/ReleaseNotes.md"\n'
    file_notes=$'/usr/share/scimtest-desktop/ReleaseNotes.md\n'
  fi

  cat >"${top_dir}/SPECS/scimtest-desktop.spec" <<EOF
%global debug_package %{nil}

Name: scimtest-desktop
Version: ${rpm_version}
Release: 1
Summary: Local SCIM, OIDC, and SAML integration testing
License: Apache-2.0
URL: https://github.com/rselbach/scimtest
BuildArch: ${rpm_arch}
${dependencies}
%description
scimtest provides a desktop interface for testing identity provider and SCIM
integrations without connecting the application under test to a production
identity provider.

%prep

%build

%install
install -Dpm0755 "%{_sourcedir}/scimtest-desktop" \
  "%{buildroot}/usr/bin/scimtest-desktop"
install -Dpm0644 "%{_sourcedir}/com.rselbach.scimtest.desktop" \
  "%{buildroot}/usr/share/applications/com.rselbach.scimtest.desktop"
${install_icons}install -Dpm0644 "%{_sourcedir}/LICENSE" \
  "%{buildroot}/usr/share/licenses/scimtest-desktop/LICENSE"
install -Dpm0644 "%{_sourcedir}/package-kind" \
  "%{buildroot}/usr/share/scimtest-desktop/package-kind"
${install_notes}
%files
%license /usr/share/licenses/scimtest-desktop/LICENSE
/usr/bin/scimtest-desktop
/usr/share/applications/com.rselbach.scimtest.desktop
${file_icons}%dir /usr/share/scimtest-desktop
/usr/share/scimtest-desktop/package-kind
${file_notes}
EOF

  rpmbuild -bb \
    --define "_topdir ${top_dir}" \
    "${top_dir}/SPECS/scimtest-desktop.spec"

  mapfile -t rpm_paths \
    < <(find "${top_dir}/RPMS/${rpm_arch}" -maxdepth 1 -type f -name '*.rpm')
  if (( ${#rpm_paths[@]} != 1 )); then
    echo "expected one RPM package, found ${#rpm_paths[@]}" >&2
    return 1
  fi
  rpm_path="${rpm_paths[0]}"
  install -m 0644 "${rpm_path}" "${output_path}"
}

main "$@"
