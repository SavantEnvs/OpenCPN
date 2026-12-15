#!/usr/bin/env bash
# mayhem/build.sh — build OpenCPN's fuzz targets and the functional selftest.
#
# The targets cover the bundled parsers that read untrusted input, compiled
# straight from upstream's sources (the full app needs a display + GL; these
# libraries don't):
#   fuzz_mdns_service  model/src/mdns_service.cpp + libs/mdns (mDNS responder)
#   fuzz_mdns_query    model/src/mdns_query.cpp reply callbacks via mdns.h mdns_query_recv (browser)
#   fuzz_n2k_parser    libs/N2KParser (NMEA2000 PGN decoding)
#   fuzz_iso8211       libs/iso8211 + libs/gdal cpl (S-57 ENC container)
#   fuzz_nmea0183      libs/nmea0183 (NMEA 0183 sentence parsing, wxBase)
#   fuzz_catalog       model/src/catalog_parser.cpp (downloaded plugin catalog XML)
#   fuzz_ais           model/src/ais_decoder.cpp AisDecoder::DecodeN0183 (AIS / ARPA /
#                      DSC lines), linked against the whole model-src library the
#                      way upstream's `tests` binary is (wx core, no display needed)
# Outputs land in build-fuzz/ and build-test/ (both gitignored by upstream's
# `build-*` rule), so the build is re-runnable and works from a clean tree.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
cd "$SRC"

OUT=build-fuzz
TST=build-test
mkdir -p "$OUT/obj" "$TST/obj"

WX_CXXFLAGS=$(wx-config --cxxflags base)
WX_LIBS=$(wx-config --libs base)

INC=(-I"$SRC/mayhem/harnesses/include" -I"$SRC/mayhem/harnesses"
     -I"$SRC/libs/mdns/include" -I"$SRC/libs/mdns/mdns-1.4.3"
     -I"$SRC/libs/N2KParser/include" -I"$SRC/libs/nmea0183/src"
     -I"$SRC/model/include" -I"$SRC/libs/pugixml"
     -I"$SRC/libs/iso8211/include" -I"$SRC/libs/gdal/include" -I"$SRC/libs/gdal/include/gdal")

LIB_SRCS=(libs/N2KParser/src/N2kMsg.cpp libs/N2KParser/src/N2kMessages.cpp libs/N2KParser/src/N2KParser.cpp
          libs/iso8211/src/ddffield.cpp libs/iso8211/src/ddffielddefn.cpp libs/iso8211/src/ddfmodule.cpp
          libs/iso8211/src/ddfrecord.cpp libs/iso8211/src/ddfsubfielddefn.cpp libs/iso8211/src/ddfutils.cpp)
for f in libs/gdal/src/cpl_*.cpp; do LIB_SRCS+=("$f"); done
for f in libs/nmea0183/src/*.cpp; do LIB_SRCS+=("$f"); done
LIB_SRCS+=(model/src/catalog_parser.cpp model/src/ocpn_utils.cpp libs/pugixml/pugixml.cpp)

# compile <objdir> <flags...> -- <sources...>
compile() {
  local dir="$1"; shift
  local flags=()
  while [ "$1" != "--" ]; do flags+=("$1"); shift; done; shift
  local pids=() s
  for s in "$@"; do
    local o="$dir/$(echo "$s" | tr '/' '_').o"
    "$CXX" -std=c++17 -w "${flags[@]}" "${INC[@]}" $WX_CXXFLAGS -c "$s" -o "$o" &
    pids+=($!)
    if [ "${#pids[@]}" -ge "$MAYHEM_JOBS" ]; then wait "${pids[0]}"; pids=("${pids[@]:1}"); fi
  done
  for p in "${pids[@]}"; do wait "$p"; done
}
obj() { echo "$1/$(echo "$2" | tr '/' '_').o"; }

# 1) the project code, instrumented (ASan+UBSan halting, DWARF 3, SanCov)
FZ=($SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link)
compile "$OUT/obj" "${FZ[@]}" -- "${LIB_SRCS[@]}" libs/mdns/src/mdns_util.cpp
"$CXX" $SANITIZER_FLAGS $DEBUG_FLAGS -w -c mayhem/lsan_off.cc -o "$OUT/obj/lsan_off.o"
"$CC" $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/obj/standalone_main.o"

N2K_OBJS=() ; ISO_OBJS=() ; NMEA_OBJS=() ; CAT_OBJS=()
for s in "${LIB_SRCS[@]}"; do
  case "$s" in
    libs/N2KParser/*) N2K_OBJS+=("$(obj "$OUT/obj" "$s")");;
    libs/nmea0183/*) NMEA_OBJS+=("$(obj "$OUT/obj" "$s")");;
    model/*|libs/pugixml/*) CAT_OBJS+=("$(obj "$OUT/obj" "$s")");;
    *) ISO_OBJS+=("$(obj "$OUT/obj" "$s")");;
  esac
done
MDNS_OBJS=("$(obj "$OUT/obj" libs/mdns/src/mdns_util.cpp)")

# 2) each harness twice: libFuzzer binary + run-once standalone reproducer
link_target() {
  local name="$1" extra_libs="$2"; shift 2
  local hobj="$OUT/obj/$name.o"
  "$CXX" -std=c++17 -w "${FZ[@]}" ${HARNESS_EXTRA_FLAGS:-} "${INC[@]}" $WX_CXXFLAGS -c "mayhem/harnesses/$name.cpp" -o "$hobj"
  "$CXX" $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$hobj" "$@" "$OUT/obj/lsan_off.o" $extra_libs -o "$OUT/$name"
  "$CXX" $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/obj/standalone_main.o" "$hobj" "$@" "$OUT/obj/lsan_off.o" $extra_libs -o "$OUT/$name-standalone"
}
# UBSan nonnull-attribute is relaxed for this one TU (mdns.h is header-only, so
# it is compiled here): service_mdns() leaves the two TXT records zeroed
# (key.str == NULL, length 0), and mdns.h then does memcpy(dst, NULL, 0) on
# every SRV/A/AAAA answer — benign, but it would halt on every valid query.
# ASan and all other UBSan checks stay on and halting.
HARNESS_EXTRA_FLAGS="-fno-sanitize=nonnull-attribute" \
  link_target fuzz_mdns_service "$WX_LIBS" "${MDNS_OBJS[@]}"
link_target fuzz_n2k_parser "" "${N2K_OBJS[@]}"
link_target fuzz_iso8211 "" "${ISO_OBJS[@]}"
link_target fuzz_nmea0183 "$WX_LIBS" "${NMEA_OBJS[@]}"
link_target fuzz_catalog "$WX_LIBS" "${CAT_OBJS[@]}"

# fuzz_ais: the model-src library (model/CMakeLists.txt `_model_src` on Linux)
# plus the bundled libs it links (observable, wxJSON, N2KParser, nmea0183,
# geoprim, pugixml, serial, IXWebSocket, wxservdisc, garmin jeeps, mongoose) and upstream's
# own test shim cli/api_shim.cpp (stubs for the plugin/GL API, as `tests` uses).
# All of it is instrumented; it goes into an archive so the linker only pulls
# what AisDecoder reaches. config.h is generated (cmake/in-files/config.h.in
# with the Linux defines upstream's configure sets).
MI="$OUT/model-include"; mkdir -p "$MI" "$OUT/model-obj"
cat > "$MI/config.h" <<'EOF_CFG'
#ifndef OCPN_CONFIG_H
#define OCPN_CONFIG_H
#define HAVE_OCPN_LOG
#define USE_GARMINHOST
#define OCPN_USE_UDEV_PORTS
#define HAVE_DIRENT_H
#define HAVE_LIBGEN_H
#define HAVE_LIBUDEV
#define HAVE_READLINK
#define HAVE_UNISTD_H
#define HAVE_LINUX_SERIAL_H
#define HAVE_SYS_STAT_H
#define HAVE_SYS_TYPES_H
#define HAVE_SYS_FCNTL_H
#define HAVE_SYS_IOCTL_H
#define PKG_TARGET "ubuntu-x86_64"
#define PKG_TARGET_VERSION "24.04"
#define CMAKE_BINARY_DIR "/tmp"
#define TEST_ROOT "/tmp/test"
#define COMPILER_SUPPORTS_CXX11
#define VERSION_MAJOR 5
#define VERSION_MINOR 13
#define VERSION_PATCH 0
#define VERSION_DATE "2026-01-01"
#define VERSION_FULL "5.13.0"
#define PACKAGE_VERSION "5.13.0"
#define DEBIAN_PPA_VERSION ""
#endif
EOF_CFG
WX_FULL_CXXFLAGS=$(wx-config --cxxflags)
WX_FULL_LIBS=$(wx-config --libs)
MODEL_DEFS=(-D__OCPN__ -DPREFIX='"/usr"' -DRAPIDJSON_HAS_STDSTRING=1 -DUSE_GARMINHOST
            -DHAVE_LIBUDEV -DHAVE_LIBUSB_10 -DOCPN_USE_UDEV_PORTS -DHAVE_LINUX_SERIAL_H)
MODEL_INC=(-I"$MI" -I"$SRC/model/include" -I"$SRC/include"
           -I"$SRC/libs/observable/include" -I"$SRC/libs/observable/include/observable"
           -I"$SRC/libs/serial/include" -I"$SRC/libs/IXWebSocket" -I"$SRC/libs/nlohmann-json/include"
           -I"$SRC/libs/wxJSON/include" -I"$SRC/libs/N2KParser/include" -I"$SRC/libs/std_filesystem/include"
           -I"$SRC/libs/geoprim/src" -I"$SRC/libs/nmea0183/src" -I"$SRC/libs/pugixml"
           -I"$SRC/libs/mongoose/include" -I"$SRC/libs/mdns/include" -I"$SRC/libs/mdns/mdns-1.4.3"
           -I"$SRC/libs/s52plib/src" -I"$SRC/libs/garmin/jeeps" -I"$SRC/libs/wxservdisc"
           -I"$SRC/libs/picosha2" $(pkg-config --cflags gio-2.0 libusb-1.0))
MODEL_SRCS=()
for f in model/src/*.cpp libs/observable/src/*.cpp libs/wxJSON/src/*.cpp libs/N2KParser/src/*.cpp \
         libs/nmea0183/src/*.cpp libs/geoprim/src/*.cpp libs/pugixml/pugixml.cpp \
         libs/serial/src/serial.cc libs/serial/src/impl/unix.cc libs/serial/src/impl/list_ports/list_ports_linux.cc \
         libs/IXWebSocket/ixwebsocket/*.cpp libs/wxservdisc/*.cpp libs/wxservdisc/*.c libs/garmin/jeeps/*.c \
         libs/mongoose/src/mongoose.c \
         cli/api_shim.cpp; do
  case "$f" in
    # not part of the Linux build (model/CMakeLists.txt: QT_ANDROID / WIN32 only)
    *android*|*win_usb_watch*|*comm_drv_n2k_canable*|*gpsusbwin*) continue;;
  esac
  MODEL_SRCS+=("$f")
done
# model_compile <objdir> <flags...>
model_compile() {
  local dir="$1"; shift
  local pids=() s o
  for s in "${MODEL_SRCS[@]}"; do
    o="$dir/$(echo "$s" | tr '/' '_').o"
    case "$s" in
      libs/wxservdisc/*.c) "$CC" -w "$@" "${MODEL_DEFS[@]}" "${MODEL_INC[@]}" -c "$s" -o "$o" & ;;
      # libs/mongoose/CMakeLists.txt: plain C, MG_ENABLE_OPENSSL
      libs/mongoose/*.c) "$CC" -w "$@" -DMG_ENABLE_OPENSSL "${MODEL_INC[@]}" -c "$s" -o "$o" & ;;
      # garmin jeeps sources are C++ (model: set_source_files_properties LANGUAGE CXX)
      *) "$CXX" -x c++ -std=c++17 -w "$@" "${MODEL_DEFS[@]}" "${MODEL_INC[@]}" $WX_FULL_CXXFLAGS -c "$s" -o "$o" & ;;
    esac
    pids+=($!)
    if [ "${#pids[@]}" -ge "$MAYHEM_JOBS" ]; then wait "${pids[0]}"; pids=("${pids[@]:1}"); fi
  done
  for p in "${pids[@]}"; do wait "$p"; done
}
model_compile "$OUT/model-obj" "${FZ[@]}"
rm -f "$OUT/libocpn_model.a"
ar rcs "$OUT/libocpn_model.a" "$OUT"/model-obj/*.o
MODEL_SYSLIBS="$WX_FULL_LIBS -lsqlite3 -ludev $(pkg-config --libs gio-2.0) -lusb-1.0 -lcurl -larchive -lssl -lcrypto -lz -lGLEW -lGL"
MODEL_LIBS="$OUT/libocpn_model.a $MODEL_SYSLIBS"
"$CXX" -std=c++17 -w "${FZ[@]}" "${MODEL_DEFS[@]}" "${MODEL_INC[@]}" $WX_FULL_CXXFLAGS -c mayhem/harnesses/fuzz_ais.cpp -o "$OUT/obj/fuzz_ais.o"
"$CXX" $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/obj/fuzz_ais.o" "$OUT/obj/lsan_off.o" $MODEL_LIBS -o "$OUT/fuzz_ais"
"$CXX" $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/obj/standalone_main.o" "$OUT/obj/fuzz_ais.o" "$OUT/obj/lsan_off.o" $MODEL_LIBS -o "$OUT/fuzz_ais-standalone"

# fuzz_mdns_query: the harness compiles model/src/mdns_query.cpp into its own TU
# (its reply callbacks are file-static), so it links a copy of the instrumented
# model archive without mdns_query.o (whose g_sk_servers / FindAll* would be
# defined twice), plus mdns_util.o (open_client_sockets, ip_address_to_string).
cp "$OUT/libocpn_model.a" "$OUT/libocpn_model_nomdnsq.a"
ar d "$OUT/libocpn_model_nomdnsq.a" model_src_mdns_query.cpp.o
HARNESS_EXTRA_FLAGS="${MODEL_DEFS[*]} ${MODEL_INC[*]} $WX_FULL_CXXFLAGS" \
  link_target fuzz_mdns_query "$OUT/libocpn_model_nomdnsq.a $MODEL_SYSLIBS" "${MDNS_OBJS[@]}"

# 3) functional selftest with NORMAL flags (no sanitizers) for mayhem/test.sh
NF=(-O1 -g $COVERAGE_FLAGS)
compile "$TST/obj" "${NF[@]}" -- "${LIB_SRCS[@]}" libs/mdns/src/mdns_util.cpp mayhem/harnesses/selftest.cpp
TOBJS=()
for s in "${LIB_SRCS[@]}" libs/mdns/src/mdns_util.cpp mayhem/harnesses/selftest.cpp; do TOBJS+=("$(obj "$TST/obj" "$s")"); done
"$CXX" $COVERAGE_FLAGS "${TOBJS[@]}" $WX_LIBS -o "$TST/selftest"

# AIS known-answer selftest: the same model-src library, NORMAL flags
mkdir -p "$TST/model-obj"
model_compile "$TST/model-obj" "${NF[@]}"
rm -f "$TST/libocpn_model.a"
ar rcs "$TST/libocpn_model.a" "$TST"/model-obj/*.o
"$CXX" -std=c++17 -w "${NF[@]}" "${MODEL_DEFS[@]}" "${MODEL_INC[@]}" $WX_FULL_CXXFLAGS -c mayhem/harnesses/ais_selftest.cpp -o "$TST/obj/ais_selftest.o"
"$CXX" $COVERAGE_FLAGS "$TST/obj/ais_selftest.o" "$TST/libocpn_model.a" $MODEL_SYSLIBS -o "$TST/ais_selftest"

# 4) upstream's own gtest suite, as test/CMakeLists.txt builds it, NORMAL flags:
#    `tests` (tests.cpp + the datetime/filter/navutil_base/route_point/chart_safety/
#    navigation_safety/n2k/rest test files + gui/src/navigation_safety.cpp) and
#    `buffer_tests`, plus `ipc-srv-tests` (ipc-srv-tests.cpp, -O0 as upstream requires,
#    registered by gtest_add_tests on Linux), all linked against the plain model-src archive above (which
#    already holds cli/api_shim.cpp) and system gtest (libs/gtest picks the system
#    libgtest/libgtest_main first, as here). The helper programs the IPC tests spawn
#    (std-instance, cli-server, ipc-client) go to $GT/test/, where CMake puts them.
GT="$TST/gtest"; mkdir -p "$GT/obj" "$GT/include" "$GT/test"
GT_ABS="$SRC/$GT"
sed -e "s|^#define CMAKE_BINARY_DIR .*|#define CMAKE_BINARY_DIR \"$GT_ABS\"|" \
    -e "s|^#define TEST_ROOT .*|#define TEST_ROOT \"$SRC/test\"|" "$MI/config.h" > "$GT/include/config.h"
# test_config.h comes from running test/test_config.cpp (the config_tests target)
"$CXX" -std=c++17 -w "${NF[@]}" $WX_FULL_CXXFLAGS test/test_config.cpp $WX_LIBS -o "$GT/test_config"
(cd "$GT/include" && ../test_config)
GT_DEFS=(-DCLIAPP -DUSE_MOCK_DEFS -DUNIT_TESTS -DTESTDATA="\"$SRC/test/testdata\""
         -DFILTER_DIR="\"$SRC/data/filters\"" -DHAVE_GLIB)
command -v curl >/dev/null && GT_DEFS+=(-DCURLPROG="\"$(command -v curl)\"")
command -v dbus-send >/dev/null && GT_DEFS+=(-DHAVE_DBUS_SEND)
GT_INC=(-I"$GT/include" -I"$SRC/gui/include" -I"$SRC/gui/include/gui")
GT_SRCS=(test/chart_safety_optional_abi_tests.cpp test/chart_safety_geometry_tests.cpp
         test/chart_safety_depth_tests.cpp test/chart_safety_service_tests.cpp
         test/navigation_safety_tests.cpp gui/src/navigation_safety.cpp test/datetime_tests.cpp
         test/tests.cpp test/filter_tests.cpp test/navutil_base_tests.cpp test/route_point_tests.cpp
         test/n2k_tests.cpp)
command -v curl >/dev/null && GT_SRCS+=(test/rest-tests.cpp)
GT_OTHER=(test/buffer_tests.cpp test/ipc-srv-tests.cpp test/std_instance.cpp test/cli_server.cpp test/ipc_client.cpp)
pids=()
for s in "${GT_SRCS[@]}" "${GT_OTHER[@]}"; do
  "$CXX" -x c++ -std=c++17 -w -O0 -g $COVERAGE_FLAGS "${GT_DEFS[@]}" "${MODEL_DEFS[@]}" "${GT_INC[@]}" "${MODEL_INC[@]}" \
    $WX_FULL_CXXFLAGS -c "$s" -o "$(obj "$GT/obj" "$s")" &
  pids+=($!)
  if [ "${#pids[@]}" -ge "$MAYHEM_JOBS" ]; then wait "${pids[0]}"; pids=("${pids[@]:1}"); fi
done
for p in "${pids[@]}"; do wait "$p"; done
GT_OBJS=(); for s in "${GT_SRCS[@]}"; do GT_OBJS+=("$(obj "$GT/obj" "$s")"); done
GTEST_LIBS="-lgtest_main -lgtest -pthread"
"$CXX" $COVERAGE_FLAGS "${GT_OBJS[@]}" "$TST/libocpn_model.a" $GTEST_LIBS $MODEL_SYSLIBS -o "$GT/tests"
"$CXX" $COVERAGE_FLAGS "$(obj "$GT/obj" test/buffer_tests.cpp)" "$TST/libocpn_model.a" $GTEST_LIBS $MODEL_SYSLIBS -o "$GT/buffer_tests"
"$CXX" $COVERAGE_FLAGS "$(obj "$GT/obj" test/ipc-srv-tests.cpp)" "$TST/libocpn_model.a" $GTEST_LIBS $MODEL_SYSLIBS -o "$GT/ipc-srv-tests"
for h in std_instance:std-instance cli_server:cli-server ipc_client:ipc-client; do
  "$CXX" $COVERAGE_FLAGS "$(obj "$GT/obj" "test/${h%%:*}.cpp")" "$TST/libocpn_model.a" $MODEL_SYSLIBS -o "$GT/test/${h##*:}"
done

ls -l "$OUT"/fuzz_* "$TST/selftest" "$TST/ais_selftest" "$GT/tests" "$GT/buffer_tests" "$GT/ipc-srv-tests"
