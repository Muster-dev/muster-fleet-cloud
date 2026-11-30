#!/usr/bin/env bash
# Muster Fleet Cloud installer — curl | bash compatible, bash 3.2+
# Usage: curl -fsSL https://raw.githubusercontent.com/Muster-dev/muster-fleet-cloud/main/install.sh | bash
#   or:  curl -fsSL ... | bash -s -- --agent --version 0.2.0 --prefix /usr/local/bin
set -euo pipefail

REPO="Muster-dev/muster-fleet-cloud"
BASE_URL="https://github.com/${REPO}/releases/download"
die() { printf '%b\n' "Error: $1" >&2; exit 1; }
info() { printf '%b\n' "$1"; }

VERSION=""; PREFIX=""; INSTALL_AGENT=0; INSTALL_TUNNEL=0; INSTALL_RELAY=0; ASSUME_YES="${MUSTER_YES:-}"
while [ $# -gt 0 ]; do
  case "$1" in
    --agent)   INSTALL_AGENT=1; shift ;;
    --tunnel)  INSTALL_TUNNEL=1; shift ;;
    --relay)   die "The relay is no longer distributed here. See https://getmuster.dev/fleet-cloud for self-hosting." ;;
    -y|--yes)  ASSUME_YES=1; shift ;;
    --all)     INSTALL_AGENT=1; INSTALL_TUNNEL=1; shift ;;
    --version) VERSION="$2"; shift 2 ;;
    --prefix)  PREFIX="$2"; shift 2 ;;
    -h|--help)
      info "Usage: install.sh [--agent] [--tunnel] [--all] [--yes] [--version VER] [--prefix DIR]"
      info ""; info "  --agent     Install muster-agent only"
      info "  --tunnel    Install muster-tunnel only"
      info "  --yes, -y   Don't ask for confirmation (also MUSTER_YES=1)"
      info "  --all       Install agent + tunnel (default)"
      info "  --version   Pin to a specific version (default: latest)"
      info "  --prefix    Install directory (default: ~/.local/bin)"; exit 0 ;;
    *) die "Unknown flag: $1" ;;
  esac
done
if [ "$INSTALL_AGENT" -eq 0 ] && [ "$INSTALL_TUNNEL" -eq 0 ] && [ "$INSTALL_RELAY" -eq 0 ]; then
  INSTALL_AGENT=1; INSTALL_TUNNEL=1
fi
PREFIX="${PREFIX:-${MUSTER_BIN_DIR:-${HOME}/.local/bin}}"

# --- detect platform -------------------------------------------------------
case "$(uname -s)" in
  Linux*)  OS="linux" ;;
  Darwin*) OS="darwin" ;;
  *)       die "Unsupported OS: $(uname -s)" ;;
esac
case "$(uname -m)" in
  x86_64)       ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)            die "Unsupported architecture: $(uname -m)" ;;
esac

# --- resolve version -------------------------------------------------------
if [ -z "$VERSION" ]; then
  info "Fetching latest release..."
  VERSION="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
    | grep '"tag_name"' | head -1 | sed 's/.*"v\([^"]*\)".*/\1/')"
  [ -z "$VERSION" ] && die "Could not determine latest version. Use --version to pin one."
fi
info "Installing muster-fleet-cloud v${VERSION} (${OS}/${ARCH})"

# --- preview + confirm -----------------------------------------------------
# Ask for confirmation only when a terminal can actually be opened.
# (curl | bash: stdin is the script, so read from /dev/tty — but /dev/tty
# exists even in CI/cloud-init where opening it fails.)
_interactive=false
if [ -z "$ASSUME_YES" ] && { : </dev/tty; } 2>/dev/null; then
  _interactive=true
fi

info ""
info "  This will install:"
info ""
info "  Binaries (${PREFIX}):"
if [ "$INSTALL_AGENT" -eq 1 ]; then info "    muster-agent     Fleet deploy agent"; fi
if [ "$INSTALL_TUNNEL" -eq 1 ]; then info "    muster-tunnel    Cloud tunnel client"; fi
if [ "$INSTALL_RELAY" -eq 1 ]; then  info "    muster-cloud     Cloud relay server"; fi
info ""

# Check if PATH addition will be needed
_needs_path=false
if ! printf '%s' "$PATH" | tr ':' '\n' | grep -qx "$PREFIX"; then
  _needs_path=true
  _shell_profile=""
  case "$(basename "${SHELL:-/bin/bash}")" in
    zsh)  _shell_profile="${HOME}/.zshrc" ;;
    bash) [ -f "${HOME}/.bash_profile" ] \
            && _shell_profile="${HOME}/.bash_profile" \
            || _shell_profile="${HOME}/.bashrc" ;;
  esac
  if [ -n "$_shell_profile" ]; then
    # Only show if not already in the file
    _already_in=false
    if [ -f "$_shell_profile" ]; then
      case "$(cat "$_shell_profile")" in *"$PREFIX"*) _already_in=true ;; esac
    fi
    if [ "$_already_in" = false ]; then
      info "  Shell config:"
      info "    ${_shell_profile}  (add ${PREFIX} to PATH)"
      info ""
    fi
  fi
fi

if [ "$_interactive" = true ]; then
  printf '  Proceed with install? [Y/n] '
  read -r _proceed </dev/tty
  case "${_proceed:-Y}" in
    [Yy]|"") ;;
    *) info ""; info "  Install cancelled."; exit 0 ;;
  esac
  info ""
fi

# --- check muster base (before installing fleet components) ----------------
_muster_found=0
command -v muster >/dev/null 2>&1 && _muster_found=1
[ -x "${HOME}/.local/bin/muster" ] && _muster_found=1
[ -d "${HOME}/.muster/repo" ] && _muster_found=1

if [ "$_muster_found" -eq 0 ]; then
  info "  muster (base) is not installed."
  if [ "$INSTALL_AGENT" -eq 1 ]; then
    info "  muster-agent requires muster on the remote machine."
  fi
  info ""

  if [ "$_interactive" = true ]; then
    printf '  Install muster first? [Y/n] '
    read -r _install_muster </dev/tty
    case "${_install_muster:-Y}" in
      [Yy]|"")
        info ""
        info "  Installing muster..."
        info ""
        if command -v curl >/dev/null 2>&1; then
          bash <(curl -fsSL https://raw.githubusercontent.com/Muster-dev/muster/main/install.sh) </dev/tty
        elif command -v wget >/dev/null 2>&1; then
          bash <(wget -qO- https://raw.githubusercontent.com/Muster-dev/muster/main/install.sh) </dev/tty
        else
          die "curl or wget required to install muster"
        fi
        info ""
        info "  Continuing with fleet cloud install..."
        info ""
        ;;
      *)
        info ""
        info "  Skipping muster install. You can install it later with:"
        info "    bash <(curl -fsSL https://getmuster.dev/install.sh)"
        info ""
        ;;
    esac
  else
    info "  Install muster first:"
    info "    bash <(curl -fsSL https://getmuster.dev/install.sh)"
    info ""
  fi
fi

# --- download + install ----------------------------------------------------
mkdir -p "$PREFIX"

download_binary() {
  _name="$1"; _url="${BASE_URL}/v${VERSION}/${_name}-${OS}-${ARCH}"; _dest="${PREFIX}/${_name}"
  _tmp="${_dest}.download.$$"
  info "  Downloading ${_name}..."
  curl -fsSL -o "$_tmp" "$_url" || { rm -f "$_tmp"; die "Download failed: $_url"; }
  # Verify against the release's checksums.txt when it has one
  _sums="$(curl -fsSL "${BASE_URL}/v${VERSION}/checksums.txt" 2>/dev/null || true)"
  if [ -n "$_sums" ]; then
    _want="$(printf '%s\n' "$_sums" | awk -v f="${_name}-${OS}-${ARCH}" '$2 == f || $2 == "*" f { print $1; exit }')"
    if command -v sha256sum >/dev/null 2>&1; then _got="$(sha256sum "$_tmp" | cut -d' ' -f1)"
    else _got="$(shasum -a 256 "$_tmp" | cut -d' ' -f1)"; fi
    if [ -n "$_want" ] && [ "$_want" != "$_got" ]; then
      rm -f "$_tmp"; die "Checksum mismatch for ${_name} (expected ${_want}, got ${_got})"
    fi
  fi
  chmod 755 "$_tmp"
  # mv replaces the file even while the old binary is running (writing over a
  # running executable fails with "Text file busy")
  mv -f "$_tmp" "$_dest" || { rm -f "$_tmp"; die "Could not install ${_dest}"; }
  info "  Installed ${_dest}"
  if [ "$_name" = "muster-agent" ] && pgrep -x muster-agent >/dev/null 2>&1; then
    info "  muster-agent is running: restart it to use the new version (systemctl restart muster-agent, or systemctl --user restart muster-agent)"
  fi
}

if [ "$INSTALL_AGENT" -eq 1 ]; then download_binary "muster-agent"; fi
if [ "$INSTALL_TUNNEL" -eq 1 ]; then download_binary "muster-tunnel"; fi
if [ "$INSTALL_RELAY" -eq 1 ]; then download_binary "muster-cloud"; fi

# --- PATH setup ------------------------------------------------------------
add_to_path() {
  _profile="$1"; _line="export PATH=\"${PREFIX}:\$PATH\""
  if [ -f "$_profile" ]; then
    case "$(cat "$_profile")" in *"$PREFIX"*) return 0 ;; esac
  fi
  printf '\n# Muster Fleet Cloud\n%s\n' "$_line" >> "$_profile"
  info "  Added ${PREFIX} to PATH in ${_profile}"
}

if ! printf '%s' "$PATH" | tr ':' '\n' | grep -qx "$PREFIX"; then
  case "$(basename "${SHELL:-/bin/bash}")" in
    zsh)  add_to_path "${HOME}/.zshrc" ;;
    bash) [ -f "${HOME}/.bash_profile" ] \
            && add_to_path "${HOME}/.bash_profile" \
            || add_to_path "${HOME}/.bashrc" ;;
    *)    info "  [note] Add ${PREFIX} to your PATH manually." ;;
  esac
fi

# --- done ------------------------------------------------------------------
info ""
info "Installation complete."
info ""
info "Next steps:"
if [ "$INSTALL_AGENT" -eq 1 ]; then info "  muster-agent --help    # run the fleet agent"; fi
if [ "$INSTALL_TUNNEL" -eq 1 ]; then info "  muster-tunnel --help   # run the tunnel client"; fi
if [ "$INSTALL_RELAY" -eq 1 ]; then info "  muster-cloud --help    # run the relay server"; fi
if ! printf '%s' "$PATH" | tr ':' '\n' | grep -qx "$PREFIX"; then
  info ""
  info "You may need to restart your shell or run:"
  info "  export PATH=\"${PREFIX}:\$PATH\""
fi
