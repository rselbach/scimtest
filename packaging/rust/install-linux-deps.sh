#!/usr/bin/env bash
# Install the desktop build and smoke-test dependencies on supported CI images.

set -euo pipefail

usage() {
  echo "usage: $0 [--build-only|--packaging-only]" >&2
}

run_elevated() {
  if (( EUID != 0 )); then
    sudo "$@"
  else
    "$@"
  fi
}

install_apt() {
  local mode="$1"
  local -a build_pkgs=(
    build-essential clang cmake curl git pkg-config
    libfontconfig1-dev libfreetype-dev libxcb1-dev
    libxkbcommon-dev libxkbcommon-x11-dev libwayland-dev
    libvulkan-dev
  )
  local -a packaging_pkgs=(
    binutils ca-certificates desktop-file-utils python3
    mesa-vulkan-drivers fonts-dejavu-core xdotool xvfb xauth dbus-x11
  )
  local -a packages=()
  local -a flags=()
  case "${mode}" in
    build)
      packages=("${build_pkgs[@]}")
      flags+=(--no-install-recommends)
      ;;
    packaging)
      packages=("${packaging_pkgs[@]}")
      flags+=(--no-install-recommends)
      ;;
    all)
      packages=("${build_pkgs[@]}" libssl-dev "${packaging_pkgs[@]}")
      ;;
  esac
  run_elevated env DEBIAN_FRONTEND=noninteractive apt-get update
  run_elevated env DEBIAN_FRONTEND=noninteractive apt-get install -y \
    "${flags[@]}" "${packages[@]}"
}

install_dnf() {
  local mode="$1"
  local -a build_pkgs=(
    gcc-c++ clang cmake curl git pkgconf-pkg-config
    fontconfig-devel freetype-devel libxcb-devel
    libxkbcommon-devel libxkbcommon-x11-devel wayland-devel
    vulkan-loader-devel
  )
  local -a packaging_pkgs=(
    desktop-file-utils python3 mesa-vulkan-drivers dejavu-sans-fonts
    xdotool xorg-x11-server-Xvfb xorg-x11-xauth dbus-daemon
    rpm-build findutils tar gzip which
  )
  local -a packages=()
  local -a flags=()
  case "${mode}" in
    build) packages=("${build_pkgs[@]}") ;;
    packaging)
      packages=("${packaging_pkgs[@]}")
      flags+=(--setopt=install_weak_deps=False)
      ;;
    all) packages=("${build_pkgs[@]}" openssl-devel "${packaging_pkgs[@]}") ;;
  esac
  run_elevated dnf install -y "${flags[@]}" "${packages[@]}"
}

install_pacman() {
  local mode="$1"
  local -a build_pkgs=(
    base-devel clang cmake curl git pkgconf
    fontconfig freetype2 libxcb libxkbcommon libxkbcommon-x11 wayland
    vulkan-headers vulkan-icd-loader
  )
  local -a packaging_pkgs=(
    desktop-file-utils python vulkan-swrast ttf-dejavu
    xdotool xorg-server-xvfb xorg-xauth dbus
  )
  local -a packages=()
  case "${mode}" in
    build) packages=("${build_pkgs[@]}") ;;
    packaging) packages=("${packaging_pkgs[@]}") ;;
    all) packages=("${build_pkgs[@]}" openssl "${packaging_pkgs[@]}") ;;
  esac
  run_elevated pacman -Syu --noconfirm --needed "${packages[@]}"
}

main() {
  local mode="all"
  if (( $# == 1 )); then
    case "$1" in
      --build-only) mode="build" ;;
      --packaging-only) mode="packaging" ;;
      *)
        usage
        return 2
        ;;
    esac
  elif (( $# > 1 )); then
    usage
    return 2
  fi

  if command -v apt-get >/dev/null; then
    install_apt "${mode}"
    return
  fi
  if command -v dnf >/dev/null; then
    install_dnf "${mode}"
    return
  fi
  if command -v pacman >/dev/null; then
    install_pacman "${mode}"
    return
  fi
  echo "unsupported distribution: apt-get, dnf, or pacman is required" >&2
  return 1
}

main "$@"
