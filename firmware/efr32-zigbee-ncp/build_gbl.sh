#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail

# Build EFR32 standalone zigbee-ncp ELF + S37 + GBL firmware inside
# ghcr.io/nabucasa/silabs-firmware-builder:latest.
#
# Supported boards:
#   --board zbt1-mg21  : EFR32MG21A020F512IM32 (<= 456 KiB flash, <= 64 KiB RAM)
#   --board zbt2-mg24  : EFR32MG24A420F1536IM40 (<= 1400 KiB flash, <= 256 KiB RAM)

export PATH="/opt/silabs/bin:/opt/toolchains/gcc-arm-none-eabi/bin:${PATH}"
export STUDIO_ADAPTER_PACK_PATH="/opt/silabs/python:/opt/silabs/zap"
export ARM_GCC_DIR="/opt/toolchains/gcc-arm-none-eabi"
export POST_BUILD_EXE="/bin/true"
export NINJA_EXE_PATH="/usr/bin/ninja"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SDK_DIR="${SDK_DIR:-/opt/silabs/sdks/simplicity_sdk_2026.6.1}"
BOARD=""
RUST_LIB=""
FFI_HEADER="${SCRIPT_DIR}/../../crates/zigbee-ncp/include/zigbee_ncp_ffi.h"
SRC_DIR="${SCRIPT_DIR}/src"
BUILD_ROOT="${SCRIPT_DIR}/build"
DIST_DIR="${SCRIPT_DIR}/dist"

usage() {
    cat <<'EOF'
Usage: build_gbl.sh --board <zbt1-mg21|zbt2-mg24> [options]

Options:
  --board <name>        Target board: zbt1-mg21 or zbt2-mg24 (required)
  --rust-lib <path>     Path to prebuilt libzigbee_ncp.a
  --ffi-header <path>   Path to zigbee_ncp_ffi.h
  --src-dir <path>      Path to C firmware source directory (default: ./src)
  --build-dir <path>    Base build directory (default: ./build)
  --dist-dir <path>     Output artifact directory (default: ./dist)
  --sdk-dir <path>      Simplicity SDK root (default: /opt/silabs/sdks/simplicity_sdk_2026.6.1)
  -h, --help            Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --board)
            BOARD="$2"
            shift 2
            ;;
        --rust-lib)
            RUST_LIB="$2"
            shift 2
            ;;
        --ffi-header)
            FFI_HEADER="$2"
            shift 2
            ;;
        --src-dir)
            SRC_DIR="$2"
            shift 2
            ;;
        --build-dir)
            BUILD_ROOT="$2"
            shift 2
            ;;
        --dist-dir)
            DIST_DIR="$2"
            shift 2
            ;;
        --sdk-dir)
            SDK_DIR="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            if [[ -z "${BOARD}" ]]; then
                BOARD="$1"
                shift
            else
                echo "ERROR: Unknown argument: $1" >&2
                usage >&2
                exit 1
            fi
            ;;
    esac
done

case "${BOARD}" in
    zbt1-mg21)
        SLCP_FILE="${SCRIPT_DIR}/zbt1_mg21.slcp"
        PROJECT_NAME="zigbee_ncp_zbt1_mg21"
        PART="EFR32MG21A020F512IM32"
        CONFIG_OVERRIDE_DIR="${SCRIPT_DIR}/config/zbt1"
        MAX_FLASH_BYTES=$((456 * 1024))
        MAX_RAM_BYTES=$((64 * 1024))
        EXPECTED_NVM3_SIZE=32768
        DEFAULT_RUST_PROFILE="release"
        BOARD_C_OPT_FLAGS=""
        ;;
    zbt2-mg24)
        SLCP_FILE="${SCRIPT_DIR}/zbt2_mg24.slcp"
        PROJECT_NAME="zigbee_ncp_zbt2_mg24"
        PART="EFR32MG24A420F1536IM40"
        CONFIG_OVERRIDE_DIR="${SCRIPT_DIR}/config/zbt2_mg24"
        MAX_FLASH_BYTES=$((1400 * 1024))
        MAX_RAM_BYTES=$((256 * 1024))
        EXPECTED_NVM3_SIZE=65536
        DEFAULT_RUST_PROFILE="release-mg24"
        BOARD_C_OPT_FLAGS="-O2"
        ;;
    *)
        echo "ERROR: --board must be 'zbt1-mg21' or 'zbt2-mg24' (got '${BOARD}')" >&2
        usage >&2
        exit 1
        ;;
esac

if [[ -z "${RUST_LIB}" ]]; then
    RUST_LIB="${SCRIPT_DIR}/../efr32-zigbee-ncp-shim/target/thumbv8m.main-none-eabihf/${DEFAULT_RUST_PROFILE}/libzigbee_ncp.a"
fi

if [[ ! -f "${SLCP_FILE}" ]]; then
    echo "ERROR: Missing .slcp file: ${SLCP_FILE}" >&2
    exit 1
fi
if [[ ! -f "${RUST_LIB}" ]]; then
    echo "ERROR: Missing Rust staticlib: ${RUST_LIB}" >&2
    exit 1
fi
if [[ ! -f "${FFI_HEADER}" ]]; then
    echo "ERROR: Missing FFI header: ${FFI_HEADER}" >&2
    exit 1
fi
if [[ ! -d "${SRC_DIR}" ]]; then
    echo "ERROR: Missing C source directory: ${SRC_DIR}" >&2
    exit 1
fi

RUST_LIB="$(cd "$(dirname "${RUST_LIB}")" && pwd)/$(basename "${RUST_LIB}")"
FFI_HEADER="$(cd "$(dirname "${FFI_HEADER}")" && pwd)/$(basename "${FFI_HEADER}")"
SRC_DIR="$(cd "${SRC_DIR}" && pwd)"
BUILD_DIR="${BUILD_ROOT}/${BOARD}"

rm -rf "${BUILD_DIR}"
mkdir -p "${BUILD_DIR}" "${DIST_DIR}"

echo "=== [1/5] slc generate (cmake) for ${BOARD} (${PART}) ==="
slc signature trust --sdk-package-path "${SDK_DIR}" >/dev/null 2>&1 || true
slc generate \
    -p "${SLCP_FILE}" \
    -d "${BUILD_DIR}" \
    --with "${PART}" \
    --sdk-package-path "${SDK_DIR}" \
    --toolchain toolchain_gcc \
    --output-type cmake \
    --force

echo "=== [2/5] Copy board config overrides, C sources, and zigbee_ncp_ffi.h ==="
if [[ -d "${CONFIG_OVERRIDE_DIR}" ]]; then
    cp -f "${CONFIG_OVERRIDE_DIR}"/*.h "${BUILD_DIR}/config/"
fi

if ! grep -qE '^[[:space:]]*#define[[:space:]]+SL_CLOCK_MANAGER_WDOG0CLK_SOURCE[[:space:]]+CMU_WDOG0CLKCTRL_CLKSEL_ULFRCO([[:space:]]|$)' "${BUILD_DIR}/config/sl_clock_manager_tree_config.h"; then
    echo "ERROR: ${BUILD_DIR}/config/sl_clock_manager_tree_config.h must set SL_CLOCK_MANAGER_WDOG0CLK_SOURCE to CMU_WDOG0CLKCTRL_CLKSEL_ULFRCO" >&2
    exit 1
fi

APP_SRC_DIR="${BUILD_DIR}/app_src"
mkdir -p "${APP_SRC_DIR}"
cp -f "${FFI_HEADER}" "${APP_SRC_DIR}/zigbee_ncp_ffi.h"

shopt -s nullglob
C_FILES=("${SRC_DIR}"/*.c)
H_FILES=("${SRC_DIR}"/*.h)
shopt -u nullglob

if [[ ${#C_FILES[@]} -eq 0 ]]; then
    echo "ERROR: No .c source files found in ${SRC_DIR}" >&2
    exit 1
fi

for f in "${H_FILES[@]}"; do
    cp -f "${f}" "${APP_SRC_DIR}/"
done

for f in "${C_FILES[@]}"; do
    base="$(basename "${f}")"
    if [[ "${base}" == "main.c" ]]; then
        cp -f "${f}" "${APP_SRC_DIR}/app_main.c"
    else
        cp -f "${f}" "${APP_SRC_DIR}/${base}"
    fi
done

echo "=== [3/5] Compile & link with arm-none-eabi-gcc + libzigbee_ncp.a ==="
cat > "${BUILD_DIR}/cmake_gcc/${PROJECT_NAME}_project.cmake" <<EOF
file(GLOB ZIGBEE_NCP_APP_SOURCES "${APP_SRC_DIR}/*.c")
target_sources(${PROJECT_NAME} PRIVATE
    \${ZIGBEE_NCP_APP_SOURCES}
)
target_include_directories(${PROJECT_NAME} PRIVATE
    "${APP_SRC_DIR}"
)
target_link_libraries(${PROJECT_NAME} PRIVATE
    "${RUST_LIB}"
)
target_link_options(${PROJECT_NAME} PRIVATE
    -Wl,--gc-sections
)
EOF
if [[ -n "${BOARD_C_OPT_FLAGS}" ]]; then
    cat >> "${BUILD_DIR}/cmake_gcc/${PROJECT_NAME}_project.cmake" <<EOF
target_compile_options(${PROJECT_NAME} PRIVATE
    ${BOARD_C_OPT_FLAGS}
)
EOF
fi

cmake \
    -S "${BUILD_DIR}/cmake_gcc" \
    -B "${BUILD_DIR}/out" \
    -G Ninja \
    -DCMAKE_TOOLCHAIN_FILE="${BUILD_DIR}/cmake_gcc/toolchain.cmake"

cmake --build "${BUILD_DIR}/out" -j"$(nproc)"

ELF_PATH="$(find "${BUILD_DIR}/out" -maxdepth 2 \( -name "${PROJECT_NAME}.out" -o -name "${PROJECT_NAME}.elf" \) | head -n 1)"
if [[ -z "${ELF_PATH}" || ! -f "${ELF_PATH}" ]]; then
    echo "ERROR: Linked ELF/OUT not found under ${BUILD_DIR}/out" >&2
    find "${BUILD_DIR}/out" -maxdepth 2 -ls >&2
    exit 1
fi

OUT_ELF="${DIST_DIR}/${PROJECT_NAME}.elf"
OUT_S37="${DIST_DIR}/${PROJECT_NAME}.s37"
OUT_GBL="${DIST_DIR}/${PROJECT_NAME}.gbl"

cp -f "${ELF_PATH}" "${OUT_ELF}"
arm-none-eabi-objcopy -O srec "${OUT_ELF}" "${OUT_S37}"

echo "=== [3.5/5] Post-link ELF & generated config verification gates ==="
NM_OUT="$(arm-none-eabi-nm -n "${OUT_ELF}")"
for sym in sl_device_init_emu nvm3_open; do
    if ! grep -qE "[[:space:]]${sym}$" <<< "${NM_OUT}"; then
        echo "ERROR: Required ELF symbol missing: ${sym}" >&2
        exit 1
    fi
done

if [[ "${BOARD}" == "zbt1-mg21" ]]; then
    if grep -qE "[[:space:]]sl_device_init_dcdc$" <<< "${NM_OUT}"; then
        echo "ERROR: Forbidden symbol sl_device_init_dcdc present on EFR32MG21 (no internal DCDC)" >&2
        exit 1
    fi
    if ! grep -rnE 'SL_IOSTREAM_USART_VCOM_FLOW_CONTROL_TYPE[[:space:]]+usartHwFlowControlCtsAndRts' "${BUILD_DIR}/config" >/dev/null 2>&1; then
        echo "ERROR: Generated config missing usartHwFlowControlCtsAndRts" >&2
        exit 1
    fi
    if ! grep -rnE 'SL_CLOCK_MANAGER_HFXO_FREQ[[:space:]]+38400000' "${BUILD_DIR}/config" >/dev/null 2>&1; then
        echo "ERROR: Generated config missing SL_CLOCK_MANAGER_HFXO_FREQ 38400000" >&2
        exit 1
    fi
else
    if ! grep -qE "[[:space:]]sl_device_init_dcdc$" <<< "${NM_OUT}"; then
        echo "ERROR: Required ELF symbol missing on EFR32MG24: sl_device_init_dcdc" >&2
        exit 1
    fi
    if ! grep -rnE 'SL_IOSTREAM_EUSART_VCOM_FLOW_CONTROL_TYPE[[:space:]]+SL_IOSTREAM_EUSART_UART_FLOW_CTRL_NONE' "${BUILD_DIR}/config" >/dev/null 2>&1; then
        echo "ERROR: Generated config missing SL_IOSTREAM_EUSART_UART_FLOW_CTRL_NONE" >&2
        exit 1
    fi
    if ! grep -rnE 'SL_CLOCK_MANAGER_HFXO_FREQ[[:space:]]+39000000' "${BUILD_DIR}/config" >/dev/null 2>&1; then
        echo "ERROR: Generated config missing SL_CLOCK_MANAGER_HFXO_FREQ 39000000" >&2
        exit 1
    fi
fi

if ! grep -rnE "NVM3_DEFAULT_NVM_SIZE[[:space:]]+${EXPECTED_NVM3_SIZE}" "${BUILD_DIR}/config" >/dev/null 2>&1; then
    echo "ERROR: Generated config missing NVM3_DEFAULT_NVM_SIZE ${EXPECTED_NVM3_SIZE}" >&2
    exit 1
fi
echo "ELF & config verification gates: OK"

echo "=== [4/5] arm-none-eabi-size & Flash/RAM ceiling enforcement ==="
SIZE_A_OUT="$(arm-none-eabi-size -A "${OUT_ELF}")"
echo "${SIZE_A_OUT}"
SIZE_OUT="$(arm-none-eabi-size "${OUT_ELF}")"
echo "${SIZE_OUT}"

# Compute true Flash (.text + .rodata + .vectors + .data, excluding .nvm flash region
# and debug sections) and true allocated SRAM (sections in 0x20000000..0x200FFFFF
# excluding Simplicity SDK's `.memory_manager_heap` free-SRAM filler section).
read -r FLASH_BYTES RAM_BYTES FREE_HEAP_BYTES NVM_BYTES <<< "$(echo "${SIZE_A_OUT}" | awk '
    BEGIN { flash=0; ram=0; free_heap=0; nvm=0 }
    NF >= 3 && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ {
        sec = $1; sz = $2 + 0; addr = $3 + 0;
        if (sec == ".nvm") {
            nvm += sz;
        } else if (sec == ".memory_manager_heap") {
            free_heap += sz;
        } else if (addr >= 536870912 && addr < 537919488) {
            # SRAM: 0x20000000 .. 0x200FFFFF
            ram += sz;
            if (sec == ".data" || sec == "text_application_ram") {
                # Initialized RAM sections also occupy Flash LMA
                flash += sz;
            }
        } else if (addr > 0 && addr < 536870912) {
            # Flash: 0x00000000 .. 0x1FFFFFFF (excluding addr==0 debug sections)
            flash += sz;
        }
    }
    END { printf "%d %d %d %d\n", flash, ram, free_heap, nvm }
')"
if [[ -z "${FLASH_BYTES}" || -z "${RAM_BYTES}" || "${FLASH_BYTES}" -eq 0 || "${RAM_BYTES}" -eq 0 ]]; then
    echo "ERROR: Failed to parse arm-none-eabi-size -A output" >&2
    exit 1
fi

echo "Board ${BOARD}: Flash=${FLASH_BYTES} B (limit ${MAX_FLASH_BYTES} B, NVM3=${NVM_BYTES} B), RAM=${RAM_BYTES} B (limit ${MAX_RAM_BYTES} B, free_sram_headroom=${FREE_HEAP_BYTES} B)"
if (( FLASH_BYTES > MAX_FLASH_BYTES )); then
    echo "ERROR: Flash usage (${FLASH_BYTES} B) exceeds ${BOARD} ceiling (${MAX_FLASH_BYTES} B)" >&2
    exit 1
fi
if (( RAM_BYTES > MAX_RAM_BYTES )); then
    echo "ERROR: RAM usage (${RAM_BYTES} B) exceeds ${BOARD} ceiling (${MAX_RAM_BYTES} B)" >&2
    exit 1
fi
echo "Flash/RAM budget check: PASS"

echo "=== [5/5] Package & verify ${PROJECT_NAME}.gbl ==="
if command -v commander >/dev/null 2>&1; then
    commander gbl create "${OUT_GBL}" --app "${OUT_ELF}"
    commander gbl parse "${OUT_GBL}"
else
    /opt/venv/bin/python3 - "${OUT_ELF}" "${OUT_GBL}" <<'PYEOF'
import sys
from pathlib import Path
from pygbl import build_application_gbl3, parse_firmware_image

elf_path = Path(sys.argv[1])
gbl_path = Path(sys.argv[2])

with elf_path.open("rb") as f:
    gbl = build_application_gbl3(f)

gbl_bytes = gbl.serialize()
gbl_path.write_bytes(gbl_bytes)

parsed = parse_firmware_image(gbl_bytes, validate=True)
print(f"GBL written: {gbl_path} ({len(gbl_bytes)} bytes)")
print(f"GBL CRC32 validated: OK ({type(parsed).__name__})")
for idx, tag in enumerate(parsed.tags):
    if hasattr(tag, "address") and hasattr(tag, "data"):
        print(f"  tag[{idx}] {type(tag).__name__}: addr=0x{tag.address:08X} len={len(tag.data)} bytes")
    else:
        print(f"  tag[{idx}] {type(tag).__name__}: {tag}")
PYEOF
fi

echo "Artifacts ready:"
echo "  ELF: ${OUT_ELF}"
echo "  S37: ${OUT_S37}"
echo "  GBL: ${OUT_GBL}"
