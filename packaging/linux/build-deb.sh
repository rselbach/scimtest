#!/usr/bin/env bash
# Package the Linux desktop executable as a Debian package.

set -euo pipefail

stage_dir=""
readonly ICON_SIZES=(16 32 48 64 128 256 512)

usage() {
  echo "usage: $0 BINARY OUTPUT_DEB VERSION ARCHITECTURE [RELEASE_NOTES]" >&2
}

cleanup() {
  if [[ -n "${stage_dir:-}" ]]; then
    rm -rf "${stage_dir}"
  fi
}

detect_glibc_version() {
  local binary_path="$1"
  local glibc_version=""

  if command -v readelf >/dev/null; then
    glibc_version="$(
      readelf --version-info "${binary_path}" 2>/dev/null \
        | { grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' || true; } \
        | sed 's/^GLIBC_//' \
        | sort -uV \
        | tail -n 1
    )"
  fi
  if [[ -n "${glibc_version}" ]]; then
    printf 'libc6 (>= %s)' "${glibc_version}"
  fi
}

join_by() {
  local sep="$1"
  shift
  local first=true
  local item

  for item in "$@"; do
    if [[ "${first}" == true ]]; then
      printf '%s' "${item}"
      first=false
    else
      printf '%s%s' "${sep}" "${item}"
    fi
  done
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
  local script_dir
  local project_root
  local glibc_dep
  local host_arch
  local installed_size_kb
  local dependencies
  local size
  local -a dep_list=()

  script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  project_root="$(cd "${script_dir}/../.." && pwd)"

  if [[ ! -x "${binary_path}" ]]; then
    echo "desktop executable missing or not executable: ${binary_path}" >&2
    return 1
  fi
  if [[ "${architecture}" != "amd64" && "${architecture}" != "arm64" ]]; then
    echo "unsupported Debian architecture: ${architecture}" >&2
    return 1
  fi
  if ! dpkg --validate-version "${version}"; then
    echo "invalid Debian package version: ${version}" >&2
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
  if [[ -n "${release_notes_path}" && ! -s "${release_notes_path}" ]]; then
    echo "release notes missing or empty: ${release_notes_path}" >&2
    return 1
  fi
  for size in "${ICON_SIZES[@]}"; do
    if [[ ! -f "${script_dir}/icons/${size}x${size}.png" ]]; then
      echo "missing icon asset: ${script_dir}/icons/${size}x${size}.png" >&2
      return 1
    fi
  done

  glibc_dep="$(detect_glibc_version "${binary_path}")"
  dep_list=(ca-certificates hicolor-icon-theme)
  if [[ -n "${glibc_dep}" ]]; then
    dep_list+=("${glibc_dep}")
  fi
  dep_list+=(
    libgcc-s1
    libfontconfig1
    libxcb1
    libxkbcommon0
    libxkbcommon-x11-0
    libwayland-client0
    libvulkan1
    libx11-6
    libx11-xcb1
    libxcursor1
    libxi6
    xdg-utils
  )
  dependencies="$(join_by ', ' "${dep_list[@]}")"

  stage_dir="$(mktemp -d)"
  trap cleanup EXIT

  install -d \
    "${stage_dir}/DEBIAN" \
    "${stage_dir}/usr/bin" \
    "${stage_dir}/usr/share/applications" \
    "${stage_dir}/usr/share/doc/scimtest-desktop" \
    "${stage_dir}/usr/share/scimtest-desktop"
  install -m 0755 "${binary_path}" \
    "${stage_dir}/usr/bin/scimtest-desktop"

  host_arch="$(dpkg --print-architecture 2>/dev/null || true)"
  if command -v strip >/dev/null && [[ "${host_arch}" == "${architecture}" ]]; then
    strip --strip-unneeded "${stage_dir}/usr/bin/scimtest-desktop"
  fi

  install -m 0644 "${script_dir}/com.rselbach.scimtest.desktop" \
    "${stage_dir}/usr/share/applications/com.rselbach.scimtest.desktop"
  for size in "${ICON_SIZES[@]}"; do
    install -d "${stage_dir}/usr/share/icons/hicolor/${size}x${size}/apps"
    install -m 0644 "${script_dir}/icons/${size}x${size}.png" \
      "${stage_dir}/usr/share/icons/hicolor/${size}x${size}/apps/com.rselbach.scimtest.png"
  done
  install -m 0644 "${project_root}/LICENSE" \
    "${stage_dir}/usr/share/doc/scimtest-desktop/copyright"
  printf 'deb\n' >"${stage_dir}/usr/share/scimtest-desktop/package-kind"
  chmod 0644 "${stage_dir}/usr/share/scimtest-desktop/package-kind"
  if [[ -n "${release_notes_path}" ]]; then
    install -m 0644 "${release_notes_path}" \
      "${stage_dir}/usr/share/scimtest-desktop/ReleaseNotes.md"
  fi

  installed_size_kb="$(du -sk "${stage_dir}/usr" | cut -f 1)"

  cat >"${stage_dir}/DEBIAN/control" <<EOF
Package: scimtest-desktop
Version: ${version}
Section: devel
Priority: optional
Architecture: ${architecture}
Installed-Size: ${installed_size_kb}
Maintainer: scimtest maintainers <rselbach@users.noreply.github.com>
Homepage: https://github.com/rselbach/scimtest
Depends: ${dependencies}
Description: Local SCIM, OIDC, and SAML integration testing
 scimtest provides a desktop interface for testing identity provider and SCIM
 integrations without connecting the application under test to a production
 identity provider.
EOF

  dpkg-deb --root-owner-group --build "${stage_dir}" "${output_path}"
}

main "$@"
