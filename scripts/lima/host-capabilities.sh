# Checks which virtualization settings the host and Lima can use.

# Compares macOS versions for the VZ and nested virtualization checks.
macos_version_at_least() {
  local REQUIRED_MAJOR="$1" REQUIRED_MINOR="$2"
  local PRODUCT_VERSION MAJOR MINOR REST

  if [[ "$(uname -s)" != "Darwin" ]]; then
    return 1
  fi

  PRODUCT_VERSION="$(sw_vers -productVersion 2>/dev/null || true)"
  if [[ -z "${PRODUCT_VERSION}" ]]; then
    return 1
  fi

  MAJOR="${PRODUCT_VERSION%%.*}"
  MINOR=0
  if [[ "${PRODUCT_VERSION}" == *.* ]]; then
    REST="${PRODUCT_VERSION#*.}"
    MINOR="${REST%%.*}"
  fi

  if [[ ! "${MAJOR}" =~ ^[0-9]+$ || ! "${MINOR}" =~ ^[0-9]+$ ]]; then
    return 1
  fi

  if (( MAJOR > REQUIRED_MAJOR )); then
    return 0
  fi
  if (( MAJOR == REQUIRED_MAJOR && MINOR >= REQUIRED_MINOR )); then
    return 0
  fi
  return 1
}

# Selects VZ and virtiofs only on macOS versions that support them together.
host_supports_vz_stack() {
  macos_version_at_least 13 0
}

# Checks for the CLI flag before generating the nestedVirtualization setting.
lima_supports_nested_virtualization_config() {
  limactl create --help 2>/dev/null | grep -q -- '--nested-virt'
}

# Uses the chip generation when Swift cannot query Apple's virtualization API.
host_is_apple_m3_or_newer() {
  local CHIP
  local GENERATION

  if ! command -v system_profiler >/dev/null 2>&1; then
    return 1
  fi

  CHIP="$(system_profiler SPHardwareDataType 2>/dev/null | awk -F': ' '/Chip: Apple M[0-9]/ { print $2; exit }')"
  if [[ "${CHIP}" =~ Apple[[:space:]]M([0-9]+) ]]; then
    GENERATION="${BASH_REMATCH[1]}"
    (( GENERATION >= 3 ))
    return
  fi

  return 1
}

# Checks whether a VZ VM can run Firecracker using macOS nested virtualization.
host_supports_vz_nested_virtualization() {
  local RESULT

  if [[ "$(uname -s)" != "Darwin" || "$(uname -m)" != "arm64" ]]; then
    return 1
  fi
  if ! macos_version_at_least 15 0; then
    return 1
  fi

  if command -v swift >/dev/null 2>&1; then
    RESULT="$(CLANG_MODULE_CACHE_PATH="${TMPDIR:-/tmp}/mantissa-swift-module-cache" swift -e 'import Virtualization
if #available(macOS 15.0, *) {
  print(VZGenericPlatformConfiguration.isNestedVirtualizationSupported ? "1" : "0")
} else {
  print("0")
}' 2>/dev/null || true)"
    case "${RESULT}" in
      1) return 0 ;;
      0) return 1 ;;
    esac
  fi

  host_is_apple_m3_or_newer
}
