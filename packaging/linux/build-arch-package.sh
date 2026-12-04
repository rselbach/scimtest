#!/usr/bin/env bash
# Package the Linux desktop executable for installation with pacman.

set -euo pipefail

stage_dir=""
readonly ICON_SIZES=(16 32 48 64 128 256 512)

usage() {
  echo "usage: $0 BINARY OUTPUT_PACKAGE VERSION ARCHITECTURE [RELEASE_NOTES]" >&2
}

cleanup() {
  if [[ -n "${stage_dir:-}" ]]; then
    rm -rf "${stage_dir}"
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
  local arch_package
  local arch_version
  local package_path
  local project_root
  local script_dir
  local size
  local file_name
  local sum
  local source_entries=""
  local sha_entries=""
  local package_icons=""
  local package_notes=""
  local -a deps=(
    'ca-certificates'
    'hicolor-icon-theme'
    'fontconfig'
    'libxcb'
    'libxkbcommon'
    'libxkbcommon-x11'
    'wayland'
    'vulkan-icd-loader'
    'libx11'
    'libxcursor'
    'libxi'
    'xdg-utils'
  )
  local -a source_files=()
  local -a package_paths=()

  script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  project_root="$(cd "${script_dir}/../.." && pwd)"
  binary_path="$(realpath "${binary_path}")"
  output_path="$(realpath -m "${output_path}")"

  if [[ ! -x "${binary_path}" ]]; then
    echo "desktop executable missing or not executable: ${binary_path}" >&2
    return 1
  fi
  case "${architecture}" in
    amd64) arch_package="x86_64" ;;
    arm64) arch_package="aarch64" ;;
    *)
      echo "unsupported Arch package architecture: ${architecture}" >&2
      return 1
      ;;
  esac

  arch_version="${version//-/_}"
  if [[ ! "${arch_version}" =~ ^[[:alnum:].+_]+$ ]]; then
    echo "invalid Arch package version: ${version}" >&2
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
  if (( EUID == 0 )); then
    echo "makepkg cannot run as root; run as an unprivileged user" >&2
    return 1
  fi
  if ! command -v makepkg >/dev/null; then
    echo "makepkg is required to build the Arch package" >&2
    return 1
  fi

  stage_dir="$(mktemp -d)"
  trap cleanup EXIT
  install -d "${stage_dir}/out"
  install -m 0755 "${binary_path}" "${stage_dir}/scimtest-desktop"
  install -m 0644 "${script_dir}/com.rselbach.scimtest.desktop" \
    "${stage_dir}/com.rselbach.scimtest.desktop"
  install -m 0644 "${project_root}/LICENSE" "${stage_dir}/LICENSE"
  printf 'pkg.tar.zst\n' >"${stage_dir}/package-kind"
  chmod 0644 "${stage_dir}/package-kind"

  source_files=(
    scimtest-desktop
    com.rselbach.scimtest.desktop
    LICENSE
    package-kind
  )
  for size in "${ICON_SIZES[@]}"; do
    file_name="icon-${size}x${size}.png"
    install -m 0644 "${script_dir}/icons/${size}x${size}.png" \
      "${stage_dir}/${file_name}"
    source_files+=("${file_name}")
    package_icons+="  install -Dpm0644 \"\${srcdir}/${file_name}\" \\"$'\n'
    package_icons+="    \"\${pkgdir}/usr/share/icons/hicolor/${size}x${size}/apps/com.rselbach.scimtest.png\""$'\n'
  done

  if [[ -n "${release_notes_path}" ]]; then
    install -m 0644 "${release_notes_path}" "${stage_dir}/ReleaseNotes.md"
    source_files+=(ReleaseNotes.md)
    package_notes=$'  install -Dpm0644 "${srcdir}/ReleaseNotes.md" \\\n'
    package_notes+=$'    "${pkgdir}/usr/share/scimtest-desktop/ReleaseNotes.md"\n'
  fi

  for file_name in "${source_files[@]}"; do
    sum="$(sha256sum "${stage_dir}/${file_name}" | cut -d ' ' -f 1)"
    source_entries+="  '${file_name}'"$'\n'
    sha_entries+="  '${sum}'"$'\n'
  done

  local dep_entries=""
  local dep
  for dep in "${deps[@]}"; do
    dep_entries+="'${dep}' "
  done

  cat >"${stage_dir}/PKGBUILD" <<EOF
pkgname=scimtest-desktop
pkgver=${arch_version}
pkgrel=1
pkgdesc='Local SCIM, OIDC, and SAML integration testing'
arch=('${arch_package}')
url='https://github.com/rselbach/scimtest'
license=('Apache-2.0')
depends=(${dep_entries% })
options=('!debug')
source=(
${source_entries})
sha256sums=(
${sha_entries})

package() {
  install -Dpm0755 "\${srcdir}/scimtest-desktop" \
    "\${pkgdir}/usr/bin/scimtest-desktop"
  install -Dpm0644 "\${srcdir}/com.rselbach.scimtest.desktop" \
    "\${pkgdir}/usr/share/applications/com.rselbach.scimtest.desktop"
${package_icons}  install -Dpm0644 "\${srcdir}/LICENSE" \
    "\${pkgdir}/usr/share/licenses/scimtest-desktop/LICENSE"
  install -Dpm0644 "\${srcdir}/package-kind" \
    "\${pkgdir}/usr/share/scimtest-desktop/package-kind"
${package_notes}}
EOF

  (
    cd "${stage_dir}"
    PKGDEST="${stage_dir}/out" makepkg --clean --force --nodeps
  )

  mapfile -t package_paths \
    < <(find "${stage_dir}/out" -maxdepth 1 -type f -name '*.pkg.tar.zst')
  if (( ${#package_paths[@]} != 1 )); then
    echo "expected one Arch package, found ${#package_paths[@]}" >&2
    return 1
  fi
  package_path="${package_paths[0]}"
  install -m 0644 "${package_path}" "${output_path}"
}

main "$@"
