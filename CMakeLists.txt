cmake_minimum_required(VERSION 3.10)
project(mqvpn VERSION 0.23.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Shared-library ABI version, consumed by BOTH the Darwin and the Linux
# mqvpn_shared blocks far below. One definition on purpose: the platform
# blocks are ~120 lines apart and only the Linux one used to carry the
# rationale, so a bump applied to that copy alone would ship a macOS dylib
# whose struct layout no longer matches its soname.
#
# Bump whenever mqvpn_stats_t (or any struct the public API fills in place)
# grows: the getters write sizeof(*out) without consulting the caller's
# struct_size, so a binary built against an older header must not resolve to
# the newer library (tests/test_abi_sizes.c fails until the bump is made).
# Bump as well whenever an exported function is removed: a
# binary linked against it would otherwise resolve to this library and fail
# with an undefined symbol at run time.
#   1 -> 2  hybrid lane/flow counters
#   2 -> 3  udp_tx_sends / udp_tx_datagrams
#   3 -> 4  callback ABI 3: the fd-based path and server socket calls are gone
set(MQVPN_SOVERSION 4)

# ---------- Options ----------
option(XQUIC_BUILD_DIR "Path to pre-built xquic build directory" "")
option(ENABLE_SANITIZERS "Enable ASan + UBSan" OFF)
option(ENABLE_MSAN "Enable MemorySanitizer" OFF)
option(MQVPN_DEBUG_QOS_OVERRIDE
       "Enable MQVPN_DGRAM_QOS_OVERRIDE env var for FEC ablation testing — debug only"
       OFF)
if(MQVPN_DEBUG_QOS_OVERRIDE)
    add_compile_definitions(MQVPN_DEBUG_QOS_OVERRIDE)
endif()

if(ENABLE_SANITIZERS)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -Werror)
    add_link_options(-fsanitize=address,undefined)
elseif(ENABLE_MSAN)
    add_compile_options(-fsanitize=memory -fno-omit-frame-pointer -fsanitize-memory-track-origins)
    add_link_options(-fsanitize=memory)
endif()

# ---------- xquic ----------
# xquic has its own complex build system (SSL dependency, etc).
# Two modes:
#   1. XQUIC_BUILD_DIR is set → use pre-built xquic from that directory
#   2. Otherwise → try add_subdirectory (requires SSL_PATH to be set)

set(XQUIC_INCLUDE_DIR ${CMAKE_SOURCE_DIR}/third_party/xquic/include)

if(XQUIC_BUILD_DIR)
    message(STATUS "Using pre-built xquic from: ${XQUIC_BUILD_DIR}")
    add_library(xquic SHARED IMPORTED)
    if(WIN32)
        set_target_properties(xquic PROPERTIES
            IMPORTED_LOCATION "${XQUIC_BUILD_DIR}/xquic.dll"
            IMPORTED_IMPLIB "${XQUIC_BUILD_DIR}/xquic.lib"
        )
        if(EXISTS "${XQUIC_BUILD_DIR}/xquic-static.lib")
            add_library(xquic-static STATIC IMPORTED)
            set_target_properties(xquic-static PROPERTIES
                IMPORTED_LOCATION "${XQUIC_BUILD_DIR}/xquic-static.lib"
            )
        endif()
    else()
        # Shared xquic's file extension differs between Darwin (.dylib) and
        # Linux (.so); the static archive name below is the same on both.
        if(APPLE)
            set(XQUIC_SHARED_LIB_NAME "libxquic.dylib")
        else()
            set(XQUIC_SHARED_LIB_NAME "libxquic.so")
        endif()
        set_target_properties(xquic PROPERTIES
            IMPORTED_LOCATION "${XQUIC_BUILD_DIR}/${XQUIC_SHARED_LIB_NAME}"
        )
        if(EXISTS "${XQUIC_BUILD_DIR}/libxquic-static.a")
            add_library(xquic-static STATIC IMPORTED)
            set_target_properties(xquic-static PROPERTIES
                IMPORTED_LOCATION "${XQUIC_BUILD_DIR}/libxquic-static.a"
            )
        endif()
    endif()
else()
    message(STATUS "Building xquic from source (requires SSL_PATH or SSL_DIR)")
    add_subdirectory(third_party/xquic)
endif()

# yyjson's own visibility("default") on definitions would beat the hidden
# preset of mqvpn_shared; an empty yyjson_api keeps its symbols out of the .so.
add_definitions(-Dyyjson_api=)

# ---------- libevent (not needed for Android / library-only builds) ----------
option(ANDROID_CROSS_COMPILE "Cross-compiling for Android (skip libevent + CLI)" OFF)

if(NOT ANDROID_CROSS_COMPILE)
    if(WIN32)
        find_package(Libevent CONFIG QUIET)
        if(NOT Libevent_FOUND)
            find_path(EVENT_INCLUDE_DIR event2/event.h)
            find_library(EVENT_LIB event)
            if(NOT EVENT_LIB)
                message(FATAL_ERROR "libevent not found. Install via vcpkg: vcpkg install libevent")
            endif()
        endif()
    else()
        find_path(EVENT_INCLUDE_DIR event2/event.h)
        find_library(EVENT_LIB event)
        if(NOT EVENT_LIB)
            message(FATAL_ERROR "libevent not found. Install: apt install libevent-dev")
        endif()
    endif()
endif()

# ---------- Hybrid mode TCP lane (lwIP) ----------
option(MQVPN_ENABLE_HYBRID_TCP_LANE
       "Build the hybrid-mode lwIP TCP lane" ON)
# Effective-value var (not the option directly): consumed by the EGRESS gate
# below and the gates STATUS marker; the single seam if a platform ever needs
# exclusion again.
set(MQVPN_HYBRID_TCP_LANE_BUILD OFF)
if(MQVPN_ENABLE_HYBRID_TCP_LANE)
    set(MQVPN_HYBRID_TCP_LANE_BUILD ON)
endif()

# iOS lwIP profile (Network Extension memory ceiling). Directory-global on purpose:
# the profile constants are consumed by lwip_core AND tcp_lane.h includers
# (mqvpn_lib, tests, fuzz, microbench) — per-target defs would silently
# split the profile across TUs. Must precede every lane target definition.
# The pre-rename spelling was a CMake option, so -DMQVPN_LWIP_MOBILE_PROFILE=ON
# arrives as a cache variable, never as a preprocessor define — the #error in
# mqvpn_lwip_profile.h cannot see it. Without this check an out-of-tree iOS
# script still passing the old flag would configure cleanly and silently build
# the desktop/router profile (512 KiB windows, 8192-pcb pool) into a Network
# Extension. Reject at configure time; the header guard covers the separate
# CMAKE_C_FLAGS path.
if(DEFINED MQVPN_LWIP_MOBILE_PROFILE OR DEFINED MQVPN_LWIP_MOBILE_RCV_SCALE)
    message(FATAL_ERROR
            "MQVPN_LWIP_MOBILE_PROFILE/MQVPN_LWIP_MOBILE_RCV_SCALE were renamed to "
            "MQVPN_LWIP_IOS_PROFILE/MQVPN_LWIP_IOS_RCV_SCALE")
endif()

option(MQVPN_LWIP_IOS_PROFILE
       "Shrink lwIP TCP-lane buffers for iOS Network Extension builds" OFF)
if(MQVPN_LWIP_IOS_PROFILE)
    add_compile_definitions(MQVPN_LWIP_IOS_PROFILE)
endif()

# Window-scale overrides. Both are #ifndef-guarded in mqvpn_lwip_profile.h, so
# they were always reachable via -DCMAKE_C_FLAGS="-DMQVPN_LWIP_RCV_SCALE=5" —
# but NOT as plain -DMQVPN_LWIP_RCV_SCALE=5, which lands in the CMake cache and
# reaches no compiler. That asymmetry was a trap: the rename tripwire above
# rejects -DMQVPN_LWIP_MOBILE_RCV_SCALE at configure time and points at
# MQVPN_LWIP_IOS_RCV_SCALE, which was then silently ignored in exactly the
# spelling the message invites — the build would quietly keep the default
# window while the operator believed they had changed it. Forward them
# explicitly (directory-global, same reason as the profile option above).
foreach(_scale_var MQVPN_LWIP_RCV_SCALE MQVPN_LWIP_IOS_RCV_SCALE)
    if(DEFINED ${_scale_var})
        if(NOT "${${_scale_var}}" MATCHES "^[0-9]+$")
            message(FATAL_ERROR
                    "${_scale_var} must be an integer shift count, got "
                    "'${${_scale_var}}'")
        endif()
        add_compile_definitions(${_scale_var}=${${_scale_var}})
    endif()
endforeach()

# ---------- Hybrid mode server-side TCP egress (Linux-only) ----------
# Server-side connect-tcp egress (src/hybrid/tcp_egress.c): POSIX sockets +
# the platform egress-fd registry (platform_linux.c only). Depends on the
# client lane (shares classifier/ACL types; serves no purpose without the
# lane protocol). Unavailability downgrades with a warning, NEVER a
# configure error — plain -DMQVPN_ENABLE_HYBRID_TCP_LANE=OFF must keep
# configuring for existing CI jobs and downstream consumers.
option(MQVPN_ENABLE_HYBRID_TCP_EGRESS
       "Build the hybrid-mode server-side TCP egress (Linux-only)" ON)
if(MQVPN_ENABLE_HYBRID_TCP_EGRESS AND MQVPN_HYBRID_TCP_LANE_BUILD
   AND NOT WIN32 AND NOT APPLE AND NOT ANDROID_CROSS_COMPILE)
    set(MQVPN_HYBRID_TCP_EGRESS_BUILD ON)
else()
    if(MQVPN_ENABLE_HYBRID_TCP_EGRESS)
        message(WARNING "MQVPN_ENABLE_HYBRID_TCP_EGRESS requested but "
                         "unavailable (requires the hybrid TCP lane, on "
                         "Linux) — forcing OFF.")
    endif()
    set(MQVPN_HYBRID_TCP_EGRESS_BUILD OFF)
endif()
# Grep target for CI (quasi-stable once asserted — treat like a log marker):
message(STATUS "mqvpn hybrid gates: LANE_BUILD=${MQVPN_HYBRID_TCP_LANE_BUILD} "
               "EGRESS_BUILD=${MQVPN_HYBRID_TCP_EGRESS_BUILD}")

# Prefer static xquic to avoid runtime library path issues
if(TARGET xquic-static)
    set(XQUIC_LIB xquic-static)
else()
    set(XQUIC_LIB xquic)
endif()

# Find SSL libraries (same ones xquic links against)
if(NOT BORINGSSL_BUILD_DIR)
    set(BORINGSSL_BUILD_DIR "${CMAKE_SOURCE_DIR}/third_party/xquic/third_party/boringssl/build")
endif()
if(ANDROID_CROSS_COMPILE)
    # find_library doesn't work for cross-compile targets; set paths directly
    if(EXISTS "${BORINGSSL_BUILD_DIR}/ssl/libssl.a")
        set(SSL_LIB "${BORINGSSL_BUILD_DIR}/ssl/libssl.a")
        set(CRYPTO_LIB "${BORINGSSL_BUILD_DIR}/crypto/libcrypto.a")
    else()
        set(SSL_LIB "${BORINGSSL_BUILD_DIR}/libssl.a")
        set(CRYPTO_LIB "${BORINGSSL_BUILD_DIR}/libcrypto.a")
    endif()
elseif(EXISTS "${BORINGSSL_BUILD_DIR}/ssl/libssl.a")
    # Prefer the sibling BoringSSL build artifacts explicitly when they
    # exist: find_library searches CMAKE_PREFIX_PATH (e.g. Homebrew on the
    # darwin CI runner) BEFORE the HINTS below, which can silently resolve
    # ssl/crypto to OpenSSL — but libxquic-static.a needs BoringSSL-only
    # symbols (SSL_set_quic_method, EVP_AEAD_*, HKDF_*, ...) at final link,
    # which only surfaces as undefined symbols when linking the CLI.
    set(SSL_LIB "${BORINGSSL_BUILD_DIR}/ssl/libssl.a")
    set(CRYPTO_LIB "${BORINGSSL_BUILD_DIR}/crypto/libcrypto.a")
elseif(EXISTS "${BORINGSSL_BUILD_DIR}/libssl.a")
    # Newer BoringSSL layouts place the archives at the build root.
    set(SSL_LIB "${BORINGSSL_BUILD_DIR}/libssl.a")
    set(CRYPTO_LIB "${BORINGSSL_BUILD_DIR}/libcrypto.a")
else()
    find_library(SSL_LIB ssl
        HINTS ${BORINGSSL_BUILD_DIR} ${BORINGSSL_BUILD_DIR}/ssl /usr/local/lib /usr/local/babassl/lib)
    find_library(CRYPTO_LIB crypto
        HINTS ${BORINGSSL_BUILD_DIR} ${BORINGSSL_BUILD_DIR}/crypto /usr/local/lib /usr/local/babassl/lib)
endif()
message(STATUS "SSL_LIB=${SSL_LIB} CRYPTO_LIB=${CRYPTO_LIB}")

# ---------- libmqvpn source files (shared between static and shared targets) ----------
set(MQVPN_LIB_SOURCES
    src/mqvpn_config.c
    src/mqvpn_clock.c
    src/mqvpn_client.c
    src/mqvpn_server.c
    src/mqvpn_conn_settings.c
    src/mqvpn_engine_keys.c
    src/mqvpn_pin.c
    src/mqvpn_link.c
    src/mqvpn_util.c
    src/path_state_machine.c
    src/flow_sched.c
    src/redundant_tx.c
    src/dedup_rx.c
    src/dgram_fq.c
    src/addr_pool.c
    src/auth.c
    src/log.c
    src/icmp.c
    src/reorder_tx.c
    src/reorder_rx.c
    src/hybrid/classifier.c
    third_party/yyjson/yyjson.c
)

include_directories(${CMAKE_SOURCE_DIR}/third_party/yyjson)
# qrcodegen: used only by the CLI's terminal QR drawing (src/qr_term.c).
include_directories(${CMAKE_SOURCE_DIR}/third_party/qrcodegen)

# Vendored code: silence its warnings only (first-party -Werror / /WX stay).
# COMPILE_FLAGS (a string) because the COMPILE_OPTIONS source property needs
# CMake 3.11. COMPILE_FLAGS lands after the directory-level flags (-Werror
# etc.) on the command line, so -w wins.
if(MSVC)
    set(YYJSON_WARN_FLAGS "/w")
else()
    set(YYJSON_WARN_FLAGS "-w")
endif()
set_source_files_properties(third_party/qrcodegen/qrcodegen.c PROPERTIES
    COMPILE_FLAGS "${YYJSON_WARN_FLAGS}")
set_source_files_properties(third_party/yyjson/yyjson.c PROPERTIES
    COMPILE_FLAGS "${YYJSON_WARN_FLAGS}"
    COMPILE_DEFINITIONS "YYJSON_DISABLE_FILE;YYJSON_DISABLE_UTILS;YYJSON_DISABLE_INCR_READER;YYJSON_READER_DEPTH_LIMIT=32")

# The only files that call BoringSSL directly (show_link.c is CLI-only): xquic exports neither a
# random source, a MAC nor a SPKI parser.
set_source_files_properties(src/mqvpn_engine_keys.c src/mqvpn_pin.c src/show_link.c PROPERTIES
    COMPILE_FLAGS "-I\"${CMAKE_SOURCE_DIR}/third_party/xquic/third_party/boringssl/include\"")

# ---------- bundled transport implementations (NOT part of the sans-I/O core) ----------
# Together with src/hybrid/tcp_egress.c (the server egress lane owns its TCP
# sockets), the only library files that issue socket calls;
# scripts/lint/check_sansio_core.sh excludes src/bind/* and that one file from
# its scan.
if(NOT WIN32)
    set(MQVPN_BIND_SOURCES
        src/bind/posix_offload.c
        src/bind/posix.c
    )
else()
    set(MQVPN_BIND_SOURCES
        src/bind/winsock.c
    )
endif()

# ---------- lwIP (hybrid mode TCP lane — see MQVPN_HYBRID_TCP_LANE_BUILD) ----------
# Deliberately single-mode: no pre-built LWIP_BUILD_DIR variant (unlike
# xquic's two-mode pattern above) — lwIP is a handful of .c files, always
# built from source. YAGNI; add a pre-built mode only if a real need appears.
if(MQVPN_HYBRID_TCP_LANE_BUILD)
set(LWIP_ROOT ${CMAKE_SOURCE_DIR}/third_party/lwip)
set(LWIP_PORT_DIR ${CMAKE_SOURCE_DIR}/src/hybrid/lwip_port)

set(LWIP_CORE_SOURCES
    ${LWIP_ROOT}/src/core/def.c
    ${LWIP_ROOT}/src/core/init.c
    ${LWIP_ROOT}/src/core/inet_chksum.c
    ${LWIP_ROOT}/src/core/ip.c
    ${LWIP_ROOT}/src/core/mem.c
    ${LWIP_ROOT}/src/core/memp.c
    ${LWIP_ROOT}/src/core/netif.c
    ${LWIP_ROOT}/src/core/pbuf.c
    ${LWIP_ROOT}/src/core/stats.c
    ${LWIP_ROOT}/src/core/sys.c
    ${LWIP_ROOT}/src/core/tcp.c
    ${LWIP_ROOT}/src/core/tcp_in.c
    ${LWIP_ROOT}/src/core/tcp_out.c
    ${LWIP_ROOT}/src/core/timeouts.c
    ${LWIP_ROOT}/src/core/ipv4/ip4.c
    ${LWIP_ROOT}/src/core/ipv4/ip4_addr.c
    ${LWIP_ROOT}/src/core/ipv4/ip4_frag.c
    ${LWIP_ROOT}/src/core/ipv4/icmp.c
    # Chunk 4: dual-stack (LWIP_IPV6=1 in lwipopts.h). MLD/dhcp6/autoconf are
    # OFF (lwipopts.h), so mld6.c/dhcp6.c are NOT needed — set pinned by the
    # linker (undefined-symbol errors), not added speculatively.
    ${LWIP_ROOT}/src/core/ipv6/ip6.c
    ${LWIP_ROOT}/src/core/ipv6/ip6_addr.c
    ${LWIP_ROOT}/src/core/ipv6/ip6_frag.c
    ${LWIP_ROOT}/src/core/ipv6/icmp6.c
    ${LWIP_ROOT}/src/core/ipv6/nd6.c
)

add_library(lwip_core STATIC ${LWIP_CORE_SOURCES})
target_include_directories(lwip_core PUBLIC
    ${LWIP_ROOT}/src/include
    ${LWIP_PORT_DIR}
)
# debug.h gates on #ifndef LWIP_NOASSERT — the macro must be entirely absent
# in Debug (defining it =0 would still disable asserts), present in Release.
target_compile_definitions(lwip_core PRIVATE $<$<CONFIG:Release>:LWIP_NOASSERT>)
# Vendored third-party code — not held to -Werror (ENABLE_SANITIZERS adds it
# at directory scope; clang trips on lwIP's tautological-compare warnings).
# GCC-syntax flag; MSVC applies /WX only to mqvpn/mqvpn_lib, never lwip_core.
if(NOT MSVC)
    target_compile_options(lwip_core PRIVATE -Wno-error)
endif()
# mqvpn_shared (a SHARED target) links this static lib below — its objects
# must be position-independent, same reason xquic-static is unusable there.
set_target_properties(lwip_core PROPERTIES POSITION_INDEPENDENT_CODE ON)

# Registered into the SAME shared list classifier.c (H1) already lives in.
# Must happen here, before MQVPN_LIB_SOURCES is consumed by add_library()
# below (mqvpn_lib) and further down (mqvpn_shared) — variable expansion in
# add_library() is immediate, not deferred.
list(APPEND MQVPN_LIB_SOURCES
    ${CMAKE_SOURCE_DIR}/src/hybrid/lwip_glue.c
    ${CMAKE_SOURCE_DIR}/src/hybrid/tcp_lane.c
    ${CMAKE_SOURCE_DIR}/src/hybrid/tcp_lane_uplink.c
)

# H2a micro-benchmark rig (Chunk 1 gate): TUN → classifier → lwIP → byte
# sink, NO QUIC. Standalone executable, deliberately NOT part of mqvpn_lib —
# links the hybrid sources directly. Driven by
# benchmarks/tcp_lane_microbench/run.sh (gate: >= 10 Gbit/s).
# harness.c is TUN/Linux-bound (<linux/if_tun.h>); the microbench is a
# Linux-only rig even where the lane itself builds.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(tcp_lane_microbench
        benchmarks/tcp_lane_microbench/harness.c
        src/hybrid/classifier.c
        src/hybrid/lwip_glue.c
        src/log.c
    )
    target_link_libraries(tcp_lane_microbench lwip_core)
    target_include_directories(tcp_lane_microbench PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
    )
    set_target_properties(tcp_lane_microbench PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
endif()

# libFuzzer target: classifier + lwIP packet-intake crash-safety (see
# fuzz/fuzz_tcp_lane.c for scope). Requires clang (-fsanitize=fuzzer is a
# clang-only flag); OFF by default so the normal build/CI is unaffected.
# Standalone executable, same "link the hybrid sources directly" shape as
# tcp_lane_microbench above — not part of mqvpn_lib.
option(MQVPN_ENABLE_FUZZING "Build libFuzzer targets (requires clang)" OFF)
if(MQVPN_ENABLE_FUZZING)
    # Fuzz-only instrumented lwIP: the production lwip_core links into the
    # non-sanitized mqvpn_lib/mqvpn_shared in this same tree, so ASan/SanCov
    # can't be added to it directly. Build a SEPARATE static lib from the
    # SAME lwIP sources with fuzzer-no-link,address (fuzzer-NO-link: only the
    # final exe carries the libFuzzer main; the lib just needs the coverage
    # instrumentation) so libFuzzer gets real coverage feedback from — and
    # ASan actually watches loads/stores inside — tcp_in.c/ip4.c/etc. Without
    # this the fuzzer explores lwIP BLIND (coverage plateaus, ASan is inert).
    # The -DCHECKSUM_CHECK_* overrides drop the ingress checksum wall
    # (lwipopts.h keeps 1 for production) so mutated packets reach the TCP
    # state machine instead of dying in ip4_input/tcp_input's checksum test.
    # -Wno-error: vendored code, same as lwip_core.
    add_library(lwip_core_fuzz STATIC ${LWIP_CORE_SOURCES})
    target_include_directories(lwip_core_fuzz PUBLIC
        ${LWIP_ROOT}/src/include
        ${LWIP_PORT_DIR}
    )
    target_compile_definitions(lwip_core_fuzz PRIVATE
        $<$<CONFIG:Release>:LWIP_NOASSERT>
        CHECKSUM_CHECK_IP=0
        CHECKSUM_CHECK_TCP=0)
    target_compile_options(lwip_core_fuzz PRIVATE
        -Wno-error -fsanitize=fuzzer-no-link,address)

    add_executable(fuzz_tcp_lane
        fuzz/fuzz_tcp_lane.c
        src/hybrid/classifier.c
        src/hybrid/lwip_glue.c
        src/log.c
    )
    target_compile_options(fuzz_tcp_lane PRIVATE -fsanitize=fuzzer,address)
    target_link_options(fuzz_tcp_lane PRIVATE -fsanitize=fuzzer,address)
    target_link_libraries(fuzz_tcp_lane PRIVATE lwip_core_fuzz)
    target_include_directories(fuzz_tcp_lane PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
    )
    set_target_properties(fuzz_tcp_lane PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
endif()
endif() # MQVPN_HYBRID_TCP_LANE_BUILD
# Same-list append as the lane sources above (still before add_library
# consumes it); EGRESS_BUILD implies LANE_BUILD, kept as a parallel
# top-level gate.
if(MQVPN_HYBRID_TCP_EGRESS_BUILD)
    list(APPEND MQVPN_LIB_SOURCES ${CMAKE_SOURCE_DIR}/src/hybrid/tcp_egress.c)
endif()

# fuzz_tcp_lane links classifier.c + lwip_glue.c directly (mirrors
# tcp_lane_microbench) against the instrumented lwip_core_fuzz built inside
# the block above — MQVPN_ENABLE_FUZZING with the hybrid TCP lane unavailable
# (Windows, or explicitly disabled) has nothing to build against.
if(MQVPN_ENABLE_FUZZING AND NOT MQVPN_HYBRID_TCP_LANE_BUILD)
    message(WARNING "MQVPN_ENABLE_FUZZING requires the hybrid TCP lane "
                     "(MQVPN_HYBRID_TCP_LANE_BUILD) — skipping fuzz_tcp_lane")
endif()

# ---------- libmqvpn (static library — no libevent, no platform I/O) ----------
add_library(mqvpn_lib STATIC ${MQVPN_LIB_SOURCES} ${MQVPN_BIND_SOURCES})
# Resolved (post-configure) core source list consumed by
# scripts/lint/check_sansio_core.sh — includes the conditional hybrid appends.
file(GENERATE OUTPUT ${CMAKE_BINARY_DIR}/mqvpn_lib_sources.txt
     CONTENT "$<JOIN:$<TARGET_PROPERTY:mqvpn_lib,SOURCES>,\n>\n")
if(WIN32)
    set_target_properties(mqvpn_lib PROPERTIES OUTPUT_NAME mqvpn_lib)
else()
    set_target_properties(mqvpn_lib PROPERTIES OUTPUT_NAME mqvpn)
endif()
target_include_directories(mqvpn_lib
    PUBLIC  $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/include>
    PRIVATE ${CMAKE_SOURCE_DIR}/src ${XQUIC_INCLUDE_DIR}
)
if(ANDROID_CROSS_COMPILE)
    # Android NDK: pthread is in libc, no separate -lpthread
    target_link_libraries(mqvpn_lib ${XQUIC_LIB} ${SSL_LIB} ${CRYPTO_LIB})
elseif(WIN32)
    target_link_libraries(mqvpn_lib ${XQUIC_LIB} ${SSL_LIB} ${CRYPTO_LIB} ws2_32)
else()
    target_link_libraries(mqvpn_lib ${XQUIC_LIB} ${SSL_LIB} ${CRYPTO_LIB} pthread)
endif()
if(MQVPN_HYBRID_TCP_LANE_BUILD)
    target_link_libraries(mqvpn_lib lwip_core)
    target_compile_definitions(mqvpn_lib PRIVATE MQVPN_HYBRID_TCP_LANE_ENABLED)
endif()
if(MQVPN_HYBRID_TCP_EGRESS_BUILD)
    target_compile_definitions(mqvpn_lib PRIVATE MQVPN_HYBRID_TCP_EGRESS_ENABLED)
endif()

# Client management protocol core: yyjson + libmqvpn.h only, no libevent, no
# platform headers (scripts/lint/check_mgmt_layering.sh). yyjson symbols
# resolve from mqvpn_lib (or yyjson.c) in the final link.
add_library(mqvpn_mgmt STATIC
    src/common/ipc/cmp_error.c
    src/common/ipc/cmp_endpoint.c
    src/mgmt/mgmt_rpc.c
    src/mgmt/mgmt_dispatch.c
    src/mgmt/mgmt_events.c
    src/mgmt/mgmt_system.c
    src/mgmt/mgmt_session.c
    src/mgmt/mgmt_methods.c
    src/mgmt/mgmt_param.c
    src/mgmt/mgmt_paths.c
    src/mgmt/mgmt_status.c
    src/mgmt/mgmt_stats.c
    src/json_stats.c
)
target_include_directories(mqvpn_mgmt PUBLIC
    ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_SOURCE_DIR}/src/common/ipc ${CMAKE_SOURCE_DIR}/src/mgmt)
if(MSVC)
    target_compile_options(mqvpn_mgmt PRIVATE /WX /utf-8)
    target_compile_definitions(mqvpn_mgmt PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()

# Endpoint glue linked into the POSIX desktop executables (Linux, macOS).
set(MQVPN_MGMT_POSIX_SRCS
    src/platform/common/mgmt_conn.c
    src/platform/common/mgmt_runtime.c
    src/platform/common/mgmt_obs.c
    src/platform/common/mgmt_provider_common.c
    src/platform/common/session_ctl.c
    src/platform/posix/mgmt_listen.c
    src/platform/posix/mgmt_provider_posix.c
)

# ---------- mqvpnctl: client management CLI ----------
# Standalone: yyjson + src/common/ipc + its own socket layer. Must not link
# mqvpn_lib / xquic / libevent (gate below; runtime check in
# scripts/ci_e2e/run_client_mgmt_ipc_test.sh). libmqvpn.h is included for
# MQVPN_VERSION_* only.
if(NOT ANDROID_CROSS_COMPILE)
    if(WIN32)
        set(MQVPN_CTL_SOCK_SRC src/cli/ctl_sock_win.c)
    else()
        set(MQVPN_CTL_SOCK_SRC src/cli/ctl_sock_posix.c)
    endif()
    add_executable(mqvpnctl
        src/cli/ctl_main.c src/cli/ctl_rpc.c src/cli/ctl_session.c
        src/cli/ctl_cmd_version.c src/cli/ctl_cmd_status.c src/cli/ctl_cmd_paths.c
        src/cli/ctl_cmd_stats.c src/cli/ctl_cmd_events.c src/cli/ctl_cmd_session.c
        ${MQVPN_CTL_SOCK_SRC}
        src/common/ipc/cmp_error.c src/common/ipc/cmp_endpoint.c
        third_party/yyjson/yyjson.c)
    target_include_directories(mqvpnctl PRIVATE
        ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/src/cli ${CMAKE_SOURCE_DIR}/src/common/ipc)
    if(WIN32)
        target_link_libraries(mqvpnctl ws2_32)
    endif()
    if(MSVC)
        target_compile_options(mqvpnctl PRIVATE /WX /utf-8)
        target_compile_definitions(mqvpnctl PRIVATE _CRT_SECURE_NO_WARNINGS)
    endif()
endif()

# Everything below requires libevent and a platform layer — skip for Android
if(NOT ANDROID_CROSS_COMPILE)

if(WIN32)

# ---------- Wintun SDK (header only — DLL loaded at runtime) ----------
set(WINTUN_INCLUDE_DIR ${CMAKE_SOURCE_DIR}/third_party/wintun)

# ---------- mqvpn CLI binary (Windows) ----------
add_executable(mqvpn
    src/main.c
    src/cli_connect.c
    src/platform/client_config_bridge.c
    src/platform/windows/platform_windows.c
    src/platform/windows/mgmt_provider_win.c
    src/platform/windows/mgmt_win_charset.c
    src/platform/windows/tun_wintun.c
    src/platform/windows/routing.c
    src/platform/windows/firewall.c
    src/platform/windows/dns.c
    src/platform/windows/net_mon.c
    src/platform/windows/cert_identity.c
    src/platform/windows/cert_verify.c
    src/platform/windows/mgmt_listen.c
    src/platform/windows/mgmt_group.c
    src/platform/common/mgmt_conn.c
    src/platform/common/mgmt_runtime.c
    src/platform/common/mgmt_obs.c
    src/platform/common/mgmt_provider_common.c
    src/platform/common/session_ctl.c
    src/platform/common/log_file.c
    src/config.c
    src/compat/getopt.c
    src/qr_term.c
    src/show_link.c
    third_party/qrcodegen/qrcodegen.c
)

target_include_directories(mqvpn PRIVATE
    ${XQUIC_INCLUDE_DIR}
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_SOURCE_DIR}/src/compat
    ${CMAKE_SOURCE_DIR}/src/platform/windows
    ${CMAKE_SOURCE_DIR}/src/platform/common
    ${WINTUN_INCLUDE_DIR}
)

if(Libevent_FOUND)
    target_link_libraries(mqvpn
        mqvpn_mgmt
        mqvpn_lib
        ${XQUIC_LIB}
        libevent::core libevent::extra
        ${SSL_LIB}
        ${CRYPTO_LIB}
        ws2_32 iphlpapi fwpuclnt ole32 crypt32 advapi32
    )
else()
    target_include_directories(mqvpn PRIVATE ${EVENT_INCLUDE_DIR})
    target_link_libraries(mqvpn
        mqvpn_mgmt
        mqvpn_lib
        ${XQUIC_LIB}
        ${EVENT_LIB}
        ${SSL_LIB}
        ${CRYPTO_LIB}
        ws2_32 iphlpapi fwpuclnt ole32 crypt32 advapi32
    )
endif()

# MSVC warnings-as-errors, scoped to first-party targets only (xquic and
# BoringSSL build in their own trees and are unaffected). Much of the
# Windows platform code has no other automated gate than this compile,
# so a silent warning here is a bug that ships.
if(MSVC)
    # /utf-8: our sources are UTF-8. Without this, MSVC decodes them in the
    # system ANSI code page, so on non-UTF-8 locales (e.g. CP932 Japanese)
    # every non-ASCII byte raises C4819 — which /WX below turns fatal. CI
    # runs an English-locale image so it never trips; build it anyway to keep
    # first-party compiles locale-independent.
    target_compile_options(mqvpn PRIVATE /WX /utf-8)
    target_compile_options(mqvpn_lib PRIVATE /WX /utf-8)
    # C4996 nags on strncpy/strerror; every use is bounds-checked with
    # explicit NUL termination (the _s variants are not portable C11).
    target_compile_definitions(mqvpn PRIVATE _CRT_SECURE_NO_WARNINGS)
    target_compile_definitions(mqvpn_lib PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()

# ---------- Tests (Windows) ----------
# The Windows branch had no tests until the certificate verifier: the option
# and enable_testing() are declared here because the Darwin and Linux
# declarations below are inside their own branches.
option(BUILD_TESTING "Build unit tests" ON)
if(BUILD_TESTING)
    enable_testing()
    # Portable identity core: same test as on Linux.
    add_executable(test_cert_identity tests/test_cert_identity.c src/platform/windows/cert_identity.c)
    target_include_directories(test_cert_identity PRIVATE ${CMAKE_SOURCE_DIR}/src/platform/windows)
    target_compile_definitions(test_cert_identity PRIVATE TEST_CERT_DIR="${CMAKE_SOURCE_DIR}/tests/certs")
    add_test(NAME test_cert_identity COMMAND test_cert_identity)
    # Phase 0 of the client management IPC: AF_UNIX listener, UDP and the
    # AF_INET wake pair on one win32 select() event_base. A failure means the
    # Windows transport becomes a named pipe (separate design).
    add_executable(test_mgmt_win_afunix tests/test_mgmt_win_afunix.c)
    target_include_directories(test_mgmt_win_afunix PRIVATE ${CMAKE_SOURCE_DIR}/src/compat)
    if(Libevent_FOUND)
        target_link_libraries(test_mgmt_win_afunix libevent::core libevent::extra ws2_32)
    else()
        target_include_directories(test_mgmt_win_afunix PRIVATE ${EVENT_INCLUDE_DIR})
        target_link_libraries(test_mgmt_win_afunix ${EVENT_LIB} ws2_32)
    endif()
    target_compile_options(test_mgmt_win_afunix PRIVATE /WX /utf-8)
    add_test(NAME test_mgmt_win_afunix COMMAND test_mgmt_win_afunix)
    # Adapter names between the ANSI code page and UTF-8 (own checks, not
    # assert(), so the Release CI build is fine).
    add_executable(test_mgmt_win_charset tests/test_mgmt_win_charset.c
        src/platform/windows/mgmt_win_charset.c)
    target_include_directories(test_mgmt_win_charset PRIVATE
        ${CMAKE_SOURCE_DIR}/src/platform/windows)
    add_test(NAME test_mgmt_win_charset COMMAND test_mgmt_win_charset)
    # SocketGroup verdict (portable C; the same test runs on Linux and macOS)
    add_executable(test_mgmt_group tests/test_mgmt_group.c src/platform/windows/mgmt_group.c)
    target_include_directories(test_mgmt_group PRIVATE ${CMAKE_SOURCE_DIR}/src/platform/windows)
    add_test(NAME test_mgmt_group COMMAND test_mgmt_group)
    # Log-file sink and its rotation (the same test runs on Linux and macOS)
    add_executable(test_log_file tests/test_log_file.c src/platform/common/log_file.c src/log.c)
    target_include_directories(test_log_file PRIVATE ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/src/platform/common)
    add_test(NAME test_log_file COMMAND test_log_file)
    # CryptoAPI half, driven with an exclusive-root chain engine. Links only
    # what it needs.
    add_executable(test_cert_verify_win tests/test_cert_verify_win.c
        src/platform/windows/cert_verify.c src/platform/windows/cert_identity.c src/log.c)
    target_include_directories(test_cert_verify_win PRIVATE
        ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/src/platform/windows)
    target_link_libraries(test_cert_verify_win crypt32)
    target_compile_definitions(test_cert_verify_win PRIVATE TEST_CERT_DIR="${CMAKE_SOURCE_DIR}/tests/certs")
    add_test(NAME test_cert_verify_win COMMAND test_cert_verify_win)
    # Bundled Winsock transport: constructor contract and send error mapping
    # through a sendto/calloc seam, send/drain over real loopback sockets.
    # Links the bind alone (the test stubs its delivery target); own checks,
    # not assert(), so the Release CI build is fine.
    add_executable(test_bind_winsock tests/test_bind_winsock.c src/bind/winsock.c src/log.c)
    target_compile_definitions(test_bind_winsock PRIVATE MQVPN_WINSOCK_TEST_SEAM)
    target_include_directories(test_bind_winsock PRIVATE
        ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src)
    target_link_libraries(test_bind_winsock ws2_32)
    add_test(NAME test_bind_winsock COMMAND test_bind_winsock)
    # Re-add decision shared with the POSIX path monitors (header only; own
    # checks, not assert(), so the Release CI build is fine).
    add_executable(test_path_readd tests/test_path_readd.c)
    target_include_directories(test_path_readd PRIVATE
        ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src)
    add_test(NAME test_path_readd COMMAND test_path_readd)
    add_executable(test_path_line tests/test_path_line.c src/mqvpn_util.c)
    target_include_directories(test_path_line PRIVATE
        ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src)
    add_test(NAME test_path_line COMMAND test_path_line)
    # Library clock on the interrupt time (own checks, not assert()).
    add_executable(test_clock_source tests/test_clock_source.c src/mqvpn_clock.c)
    target_include_directories(test_clock_source PRIVATE
        ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src)
    add_test(NAME test_clock_source COMMAND test_clock_source)
    # Client management IPC: protocol, connection layer and the AF_UNIX
    # listener (driven by scripts/ci_e2e/run_client_mgmt_ipc_test.sh).
    add_executable(test_cmp_error tests/test_cmp_error.c src/common/ipc/cmp_error.c)
    add_executable(test_cmp_endpoint tests/test_cmp_endpoint.c src/common/ipc/cmp_endpoint.c)
    add_executable(test_mgmt_dispatch tests/test_mgmt_dispatch.c third_party/yyjson/yyjson.c)
    target_link_libraries(test_mgmt_dispatch mqvpn_mgmt)
    add_executable(test_mgmt_session tests/test_mgmt_session.c third_party/yyjson/yyjson.c)
    target_link_libraries(test_mgmt_session mqvpn_mgmt)
    add_executable(test_mgmt_status tests/test_mgmt_status.c third_party/yyjson/yyjson.c)
    target_link_libraries(test_mgmt_status mqvpn_mgmt)
    add_executable(test_mgmt_paths tests/test_mgmt_paths.c third_party/yyjson/yyjson.c)
    target_link_libraries(test_mgmt_paths mqvpn_mgmt)
    add_executable(test_mgmt_stats tests/test_mgmt_stats.c third_party/yyjson/yyjson.c)
    target_link_libraries(test_mgmt_stats mqvpn_mgmt)
    add_executable(test_mgmt_events tests/test_mgmt_events.c third_party/yyjson/yyjson.c)
    target_link_libraries(test_mgmt_events mqvpn_mgmt)
    add_executable(test_mgmt_obs tests/test_mgmt_obs.c src/platform/common/mgmt_obs.c
        src/mqvpn_util.c third_party/yyjson/yyjson.c)
    target_link_libraries(test_mgmt_obs mqvpn_mgmt)
    add_executable(test_mgmt_provider_common tests/test_mgmt_provider_common.c
        src/platform/common/mgmt_provider_common.c src/platform/common/mgmt_obs.c)
    target_link_libraries(test_mgmt_provider_common mqvpn_mgmt mqvpn_lib ${XQUIC_LIB}
        ${SSL_LIB} ${CRYPTO_LIB} ws2_32 iphlpapi fwpuclnt ole32 crypt32 advapi32)
    add_executable(test_mgmt_conn tests/test_mgmt_conn.c src/platform/common/mgmt_conn.c
        src/log.c third_party/yyjson/yyjson.c)
    add_executable(test_session_ctl tests/test_session_ctl.c
        src/platform/common/session_ctl.c src/platform/common/mgmt_obs.c
        src/mqvpn_util.c src/log.c third_party/yyjson/yyjson.c)
    add_executable(mgmt_endpoint_host tests/mgmt_endpoint_host.c
        src/platform/common/mgmt_conn.c src/platform/windows/mgmt_listen.c
        src/platform/windows/mgmt_group.c src/log.c third_party/yyjson/yyjson.c)
    add_executable(mgmt_raw_client tests/mgmt_raw_client.c src/cli/ctl_sock_win.c)
    target_link_libraries(mgmt_raw_client ws2_32)
    foreach(t test_mgmt_conn test_session_ctl mgmt_endpoint_host)
        target_link_libraries(${t} mqvpn_mgmt)
        if(Libevent_FOUND)
            target_link_libraries(${t} libevent::core libevent::extra ws2_32)
        else()
            target_link_libraries(${t} ${EVENT_LIB} ws2_32)
        endif()
    endforeach()
    target_link_libraries(mgmt_endpoint_host advapi32)
    foreach(t test_cmp_error test_cmp_endpoint test_mgmt_dispatch test_mgmt_session test_mgmt_status test_mgmt_paths test_mgmt_stats test_mgmt_events test_mgmt_obs test_mgmt_provider_common test_mgmt_conn
              test_session_ctl mgmt_endpoint_host mgmt_raw_client)
        target_include_directories(${t} PRIVATE
            ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src
            ${CMAKE_SOURCE_DIR}/src/platform/common
            ${CMAKE_SOURCE_DIR}/src/platform/windows
            ${CMAKE_SOURCE_DIR}/src/cli ${CMAKE_SOURCE_DIR}/src/common/ipc)
        if(NOT Libevent_FOUND)
            target_include_directories(${t} PRIVATE ${EVENT_INCLUDE_DIR})
        endif()
        set_target_properties(${t} PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
    endforeach()
    foreach(t test_cmp_error test_cmp_endpoint test_mgmt_dispatch test_mgmt_session test_mgmt_status test_mgmt_paths test_mgmt_stats test_mgmt_events test_mgmt_obs test_mgmt_provider_common test_mgmt_conn test_session_ctl)
        add_test(NAME ${t} COMMAND ${t})
    endforeach()
    if(MSVC)
        # same gate as the product build; target-scoped options are not inherited
        foreach(t test_cert_identity test_cert_verify_win test_bind_winsock test_path_readd test_path_line test_clock_source test_mgmt_win_charset test_mgmt_group test_log_file
                  test_cmp_error test_cmp_endpoint test_mgmt_dispatch test_mgmt_session test_mgmt_status test_mgmt_paths test_mgmt_stats test_mgmt_events test_mgmt_obs test_mgmt_provider_common test_mgmt_conn test_session_ctl mgmt_endpoint_host mgmt_raw_client)
            target_compile_options(${t} PRIVATE /WX /utf-8)
            target_compile_definitions(${t} PRIVATE _CRT_SECURE_NO_WARNINGS)
        endforeach()
    endif()
endif()

elseif(APPLE)

# ---------- mqvpn CLI binary (Darwin) ----------
# Darwin platform layer: client mode is fully wired (drop+reactivate path
# lifecycle, routing, killswitch, DNS). Server mode + control_socket are
# intentionally not ported here (server mode is not built on macOS in v1).
# This branch exists so CMake picks up APPLE instead of falling into the
# Linux else() below (which would pull in netlink_mon.c and Linux
# tun.c/dns.c and fail to compile on Darwin).
add_executable(mqvpn
    src/main.c
    src/cli_connect.c
    src/platform/client_config_bridge.c
    src/platform/darwin/platform_darwin.c
    src/platform/darwin/route_mon.c
    src/platform/posix/netmon_common.c
    src/platform/posix/path_table.c
    src/platform/darwin/tun_utun.c
    src/platform/darwin/routing.c
    src/platform/darwin/dns.c
    src/platform/darwin/killswitch.c
    src/platform/posix/status.c
    src/platform/posix/dns_common.c
    ${MQVPN_MGMT_POSIX_SRCS}
    src/platform/common/log_file.c
    src/config.c
)

target_include_directories(mqvpn PRIVATE
    ${XQUIC_INCLUDE_DIR}
    ${EVENT_INCLUDE_DIR}
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_SOURCE_DIR}/src/platform/posix
    ${CMAKE_SOURCE_DIR}/src/platform/darwin
    ${CMAKE_SOURCE_DIR}/src/platform/common
)

target_link_libraries(mqvpn
    mqvpn_mgmt
    mqvpn_lib
    ${XQUIC_LIB}
    ${EVENT_LIB}
    ${SSL_LIB}
    ${CRYPTO_LIB}
    pthread
    dl
    m
    c++ # C++ runtime for BoringSSL; macOS SDKs ship libc++, not libstdc++
)

# Compile gate for CI: builds the Darwin platform TUs as a standalone
# OBJECT target, independent of the full CLI link above. See
# .github/workflows/ci.yml darwin job.
add_library(mqvpn_darwin_platform OBJECT
    src/platform/client_config_bridge.c
    src/platform/darwin/platform_darwin.c
    src/platform/darwin/route_mon.c
    src/platform/posix/netmon_common.c
    src/platform/posix/path_table.c
    src/platform/darwin/tun_utun.c
    src/platform/darwin/routing.c
    src/platform/darwin/dns.c
    src/platform/darwin/killswitch.c
    src/platform/posix/status.c
    src/platform/posix/dns_common.c
    ${MQVPN_MGMT_POSIX_SRCS}
)

target_include_directories(mqvpn_darwin_platform PRIVATE
    ${XQUIC_INCLUDE_DIR}
    ${EVENT_INCLUDE_DIR}
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_SOURCE_DIR}/src/platform/posix
    ${CMAKE_SOURCE_DIR}/src/platform/darwin
    ${CMAKE_SOURCE_DIR}/src/platform/common
    ${CMAKE_SOURCE_DIR}/src/common/ipc
    ${CMAKE_SOURCE_DIR}/src/mgmt
)

# Shared library variant — mirrors the Linux mqvpn_shared block below (kept
# per-branch: everything past the platform split, tests/install/CPack
# included, is Linux-only; same SOVERSION rationale as the Linux block).
# Links c++ (not stdc++) for BoringSSL's C++ internals — macOS SDKs ship
# libc++ only, and a .dylib must fully resolve its symbols at link time.
add_library(mqvpn_shared SHARED ${MQVPN_LIB_SOURCES} ${MQVPN_BIND_SOURCES})
set_target_properties(mqvpn_shared PROPERTIES
    OUTPUT_NAME mqvpn
    SOVERSION ${MQVPN_SOVERSION}
    C_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON
)
target_include_directories(mqvpn_shared
    PUBLIC  $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/include>
    PRIVATE ${CMAKE_SOURCE_DIR}/src ${XQUIC_INCLUDE_DIR}
)
# Shared lib links shared xquic, same as Linux (static .a is unusable there
# for -fPIC reasons; kept symmetric here even though clang on Darwin emits
# PIC by default).
target_link_libraries(mqvpn_shared xquic ${SSL_LIB} ${CRYPTO_LIB} pthread c++)

# Keep in sync with the Linux twin (the mqvpn_shared lane block in the
# Linux branch below).
if(MQVPN_HYBRID_TCP_LANE_BUILD)
    target_link_libraries(mqvpn_shared lwip_core)
    target_compile_definitions(mqvpn_shared PRIVATE MQVPN_HYBRID_TCP_LANE_ENABLED)
endif()
if(MQVPN_HYBRID_TCP_EGRESS_BUILD)
    target_compile_definitions(mqvpn_shared PRIVATE MQVPN_HYBRID_TCP_EGRESS_ENABLED)
endif()

# ---------- Tests (Darwin) ----------
# Only the tests that exercise Darwin-specific parsing/formatting run here
# (plus the hybrid TCP-lane unit test below); the full unit suite stays
# Linux-only (see the Linux branch below).
option(BUILD_TESTING "Build unit tests" ON)
if(BUILD_TESTING)
    enable_testing()
    add_test(NAME check_lwip_profile_invariance
             COMMAND bash ${CMAKE_SOURCE_DIR}/tests/check_lwip_profile_invariance.sh)
    # Build-script test, not a library one: it needs no target, no submodule
    # and no network (throwaway git repos in a temp dir), so it is registered
    # unconditionally alongside the profile check rather than behind the lane.
    add_test(NAME check_bssl_build_guard
             COMMAND bash ${CMAKE_SOURCE_DIR}/tests/check_bssl_build_guard.sh)
    add_executable(test_route_parse_darwin
        tests/test_route_parse_darwin.c src/platform/darwin/routing.c
        src/platform/posix/dns_common.c src/log.c)
        # dns_common.c: routing.c calls mqvpn_sa_host_prefix/mqvpn_sa_ntop —
        # omitting it fails the darwin CI link with undefined symbols
    add_executable(test_dns_backup_darwin
        tests/test_dns_backup_darwin.c src/platform/darwin/dns.c
        src/platform/posix/dns_common.c src/log.c)

    # PATH-stub state machine tests (Task 10): inject fake networksetup/
    # route/pfctl scripts via PATH (tests/fake_cmd.h) and drive the real
    # apply/restore/setup/cleanup state machines end to end. Complement the
    # pure-function tests above (test_route_parse_darwin / test_dns_backup_
    # darwin), which never fork+exec anything.
    add_executable(test_dns_state_darwin
        tests/test_dns_state_darwin.c src/platform/darwin/dns.c
        src/platform/posix/dns_common.c src/log.c)
    add_executable(test_routing_seq_darwin
        tests/test_routing_seq_darwin.c src/platform/darwin/routing.c
        src/platform/posix/dns_common.c src/log.c)
    # killswitch.c's build_pf_rules() is static, so this TU #includes
    # killswitch.c directly (test_status.c's idiom) rather than linking it —
    # only log.c is needed alongside.
    add_executable(test_killswitch_rules_darwin
        tests/test_killswitch_rules_darwin.c src/log.c)
    # Path status log line (header only + the status-name helper).
    add_executable(test_path_line tests/test_path_line.c src/mqvpn_util.c)

    foreach(t test_route_parse_darwin test_dns_backup_darwin
              test_dns_state_darwin test_routing_seq_darwin test_killswitch_rules_darwin
              test_path_line)
        target_include_directories(${t} PRIVATE
            ${EVENT_INCLUDE_DIR}   # platform_internal.h includes <event2/event.h>;
                                   # brew's /opt/homebrew/include is not a default search path
            ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src
            ${CMAKE_SOURCE_DIR}/src/platform/posix
            ${CMAKE_SOURCE_DIR}/src/platform/darwin)
        add_test(NAME ${t} COMMAND ${t})
    endforeach()

    # Bundled POSIX transport over real loopback sockets — the only test of
    # the bind's non-Linux branch, which macOS and iOS run. Links the bind
    # alone (the test stubs its two delivery targets). Keep in sync with the
    # Linux twin (the test_bind_posix_socket block in the Linux branch below).
    add_executable(test_bind_posix_socket tests/test_bind_posix_socket.c
        src/bind/posix.c src/bind/posix_offload.c src/log.c)
    target_include_directories(test_bind_posix_socket PRIVATE
        ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src)
    add_test(NAME test_bind_posix_socket COMMAND test_bind_posix_socket)

    # Hybrid TCP-lane unit test — keep in sync with the Linux twin (the
    # test_tcp_lane block in the Linux branch below). The test TU
    # #include's BOTH src/hybrid/tcp_lane.c AND src/hybrid/tcp_lane_uplink.c
    # (one logical module — see src/hybrid/tcp_lane_internal.h); do NOT
    # also list either .c here. lwIP + port include dirs arrive via
    # lwip_core's PUBLIC include directories.
    if(MQVPN_HYBRID_TCP_LANE_BUILD)
        add_executable(test_tcp_lane tests/test_tcp_lane.c src/hybrid/classifier.c
                       src/hybrid/lwip_glue.c src/log.c)
        target_link_libraries(test_tcp_lane lwip_core)
        target_include_directories(test_tcp_lane PRIVATE
            ${CMAKE_SOURCE_DIR}/src
            ${CMAKE_SOURCE_DIR}/include
        )
        add_test(NAME test_tcp_lane COMMAND test_tcp_lane)
        # Same two lane TUs against the real lwIP stack (no write hooks).
        add_executable(test_tcp_lane_rto tests/test_tcp_lane_rto.c src/hybrid/classifier.c
                       src/hybrid/lwip_glue.c src/log.c)
        target_link_libraries(test_tcp_lane_rto lwip_core)
        target_include_directories(test_tcp_lane_rto PRIVATE
            ${CMAKE_SOURCE_DIR}/src
            ${CMAKE_SOURCE_DIR}/include
        )
        add_test(NAME test_tcp_lane_rto COMMAND test_tcp_lane_rto)
    endif()

    # test_config / test_conn_settings — copied from the Linux definitions
    # below (:681 / :866); kept in sync so Tasks 6-8's red/green loops are
    # not vacuous on darwin. Link diff vs Linux: dl/m are folded into
    # libSystem here, and stdc++ becomes c++ (libc++).
    add_executable(test_config tests/test_config.c src/config.c src/redundant_tx.c src/log.c third_party/yyjson/yyjson.c)
    target_include_directories(test_config PRIVATE
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/include)
    add_test(NAME test_config COMMAND test_config)

    add_executable(test_conn_settings tests/test_conn_settings.c)
    target_link_libraries(test_conn_settings mqvpn_lib ${XQUIC_LIB} ${SSL_LIB}
                          ${CRYPTO_LIB} c++)
    target_include_directories(test_conn_settings PRIVATE
        ${CMAKE_SOURCE_DIR}/src ${XQUIC_INCLUDE_DIR})
    set_target_properties(test_conn_settings PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
    add_test(NAME test_conn_settings COMMAND test_conn_settings)
endif()

else() # NOT WIN32, NOT APPLE — Linux

# Shared library variant
add_library(mqvpn_shared SHARED ${MQVPN_LIB_SOURCES} ${MQVPN_BIND_SOURCES})
set_target_properties(mqvpn_shared PROPERTIES
    OUTPUT_NAME mqvpn
    # Defined once at the top of this file, with the bump history — both this
    # block and the Darwin twin above read it, so they cannot drift.
    SOVERSION ${MQVPN_SOVERSION}
    C_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON
)
target_include_directories(mqvpn_shared
    PUBLIC  $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/include>
    PRIVATE ${CMAKE_SOURCE_DIR}/src ${XQUIC_INCLUDE_DIR}
)
# Shared lib needs shared xquic (static .a lacks -fPIC)
# stdc++: BoringSSL's C++ internals (the Darwin twin links c++)
target_link_libraries(mqvpn_shared xquic ${SSL_LIB} ${CRYPTO_LIB} pthread stdc++)
# Fail the link when libxquic.so does not export a function libmqvpn calls
# (the CLI links xquic statically and would not notice). Sanitizer builds
# are left out: clang does not link the sanitizer runtime into a .so.
if(NOT ENABLE_SANITIZERS AND NOT ENABLE_MSAN)
    # LINK_FLAGS, not target_link_options(): that needs CMake 3.13
    set_property(TARGET mqvpn_shared APPEND_STRING PROPERTY LINK_FLAGS " -Wl,--no-undefined")
endif()
if(MQVPN_HYBRID_TCP_LANE_BUILD)
    target_link_libraries(mqvpn_shared lwip_core)
    target_compile_definitions(mqvpn_shared PRIVATE MQVPN_HYBRID_TCP_LANE_ENABLED)
endif()
if(MQVPN_HYBRID_TCP_EGRESS_BUILD)
    target_compile_definitions(mqvpn_shared PRIVATE MQVPN_HYBRID_TCP_EGRESS_ENABLED)
endif()

# ---------- mqvpn CLI binary ----------
# Links libmqvpn for the library API; keeps platform-specific files separate.
add_executable(mqvpn
    src/main.c
    src/cli_connect.c
    src/platform/client_config_bridge.c
    src/platform/linux/platform_linux.c
    src/platform/linux/netlink_mon.c
    src/platform/posix/netmon_common.c
    src/platform/posix/path_table.c
    src/platform/linux/route_check.c
    src/platform/linux/control_socket.c
    src/platform/posix/status.c
    src/platform/linux/routing.c
    src/platform/linux/killswitch.c
    src/platform/linux/tun.c
    src/platform/linux/tun_offload.c
    src/platform/linux/dns.c
    src/platform/posix/dns_common.c
    ${MQVPN_MGMT_POSIX_SRCS}
    src/platform/common/log_file.c
    src/config.c
    src/qr_term.c
    src/show_link.c
    third_party/qrcodegen/qrcodegen.c
)

target_include_directories(mqvpn PRIVATE
    ${XQUIC_INCLUDE_DIR}
    ${EVENT_INCLUDE_DIR}
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_SOURCE_DIR}/src/platform/posix
    ${CMAKE_SOURCE_DIR}/src/platform/linux
    ${CMAKE_SOURCE_DIR}/src/platform/common
)

target_link_libraries(mqvpn
    mqvpn_mgmt
    mqvpn_lib
    ${XQUIC_LIB}
    ${EVENT_LIB}
    ${SSL_LIB}
    ${CRYPTO_LIB}
    pthread
    dl
    m
    stdc++
)

# Private systemd/NAT helper; deliberately shares the CLI config parser.
add_executable(mqvpn-nat-config src/nat_config.c src/config.c
    src/redundant_tx.c src/log.c third_party/yyjson/yyjson.c)
target_include_directories(mqvpn-nat-config PRIVATE
    ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/include)

# libFuzzer target: control-API request parsing crash-safety (see
# fuzz/fuzz_control_dispatch.c for scope). Lives here — not in the
# fuzz_tcp_lane block above — because control_socket.c is Linux-only and
# needs libevent, both guaranteed in this branch. The TU #include's
# control_socket.c to reach the file-local dispatch(); mqvpn_lib resolves
# the NULL-guarded mqvpn_server_* calls (log.c is inside mqvpn_lib — do
# not add it here). Only the fuzz TU and yyjson.c are instrumented — that
# covers the dispatch + argument-extraction surface and the JSON parser;
# library-side validation of extracted strings short-circuits at the
# server=NULL guard and is out of scope (see the TU).
if(MQVPN_ENABLE_FUZZING)
    add_executable(fuzz_control_dispatch fuzz/fuzz_control_dispatch.c src/json_stats.c third_party/yyjson/yyjson.c)
    target_compile_options(fuzz_control_dispatch PRIVATE -fsanitize=fuzzer,address)
    target_link_options(fuzz_control_dispatch PRIVATE -fsanitize=fuzzer,address)
    target_link_libraries(fuzz_control_dispatch PRIVATE
        mqvpn_lib ${XQUIC_LIB} ${EVENT_LIB} ${SSL_LIB} ${CRYPTO_LIB}
        pthread dl m stdc++)
    target_include_directories(fuzz_control_dispatch PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/src/platform/linux
        ${CMAKE_SOURCE_DIR}/src/platform/posix
        ${CMAKE_SOURCE_DIR}/include
        ${EVENT_INCLUDE_DIR}
        ${XQUIC_INCLUDE_DIR})
    set_target_properties(fuzz_control_dispatch PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
endif()

# ---------- Tests ----------
option(BUILD_TESTING "Build unit tests" ON)
if(BUILD_TESTING)
    enable_testing()
    add_test(NAME check_lwip_profile_invariance
             COMMAND bash ${CMAKE_SOURCE_DIR}/tests/check_lwip_profile_invariance.sh)
    # Build-script test, not a library one: it needs no target, no submodule
    # and no network (throwaway git repos in a temp dir), so it is registered
    # unconditionally alongside the profile check rather than behind the lane.
    add_test(NAME check_bssl_build_guard
             COMMAND bash ${CMAKE_SOURCE_DIR}/tests/check_bssl_build_guard.sh)

    # Committed certificate fixtures must be one consistent set (openssl
    # verify on the DER files + the exact patched bytes the identity tests
    # depend on). Bash + openssl + python3 only, no target.
    add_test(NAME check_cert_fixtures
             COMMAND bash ${CMAKE_SOURCE_DIR}/tests/check_cert_fixtures.sh)

    # Each test links only the source files it needs (no xquic dependency)
    add_executable(test_config  tests/test_config.c  src/config.c  src/redundant_tx.c src/log.c third_party/yyjson/yyjson.c)
    add_executable(test_auth    tests/test_auth.c    src/auth.c    src/log.c)
    add_executable(test_session tests/test_session.c src/addr_pool.c src/log.c)
    add_executable(test_dns     tests/test_dns.c     src/platform/linux/dns.c     src/platform/posix/dns_common.c     src/log.c)
    add_executable(test_route_check tests/test_route_check.c src/platform/linux/route_check.c src/log.c)
    add_executable(test_helper_proc tests/test_helper_proc.c)
    target_include_directories(test_helper_proc PRIVATE src/platform/linux)
    add_executable(test_flow_sched tests/test_flow_sched.c src/flow_sched.c src/log.c)
    add_executable(test_redundant_tx tests/test_redundant_tx.c src/redundant_tx.c)
    add_executable(test_dedup_rx tests/test_dedup_rx.c src/dedup_rx.c)
    add_executable(test_dgram_fq tests/test_dgram_fq.c src/dgram_fq.c)
    add_executable(test_status tests/test_status.c third_party/yyjson/yyjson.c)
    add_executable(test_path_state_machine
        tests/test_path_state_machine.c
        src/path_state_machine.c
    )
    # The FSM against the transition oracle generated from the TLA+ model
    # (formal/oracle/). -UNDEBUG keeps path_invariant_check() live in this
    # target's own copy of path_state_machine.c, Release builds included.
    add_executable(test_path_slot_oracle
        tests/test_path_slot_oracle.c
        src/path_state_machine.c
    )
    target_include_directories(test_path_slot_oracle PRIVATE ${CMAKE_SOURCE_DIR}/formal/oracle)
    target_compile_options(test_path_slot_oracle PRIVATE -UNDEBUG)
    add_executable(test_reorder_common tests/test_reorder_common.c)
    add_executable(test_reorder_tx tests/test_reorder_tx.c src/reorder_tx.c src/log.c)
    # test_reorder_rx #include's src/reorder_rx.c to reach the file-local ring;
    # do NOT also list reorder_rx.c here (it would compile the TU twice).
    # mqvpn_config.c is linked (separate TU) for the composed-builder bridge test.
    add_executable(test_reorder_rx tests/test_reorder_rx.c src/mqvpn_config.c src/redundant_tx.c src/log.c third_party/yyjson/yyjson.c)
    add_executable(test_reorder_config tests/test_reorder_config.c src/mqvpn_config.c src/config.c src/redundant_tx.c src/log.c third_party/yyjson/yyjson.c)
    # Parity test for the shared CLI→library config bridge: pins every field
    # forwarded by mqvpn_platform_apply_client_config so a new knob cannot be
    # bridged on one platform and dropped on another (see the bridge TU).
    add_executable(test_config_bridge tests/test_config_bridge.c src/platform/client_config_bridge.c src/mqvpn_config.c src/redundant_tx.c src/log.c third_party/yyjson/yyjson.c)
    # The config file table and the library setters must accept the same values.
    add_executable(test_config_parity tests/test_config_parity.c src/config.c src/mqvpn_config.c src/redundant_tx.c src/log.c third_party/yyjson/yyjson.c)
    # CLI link handling: the unit test needs only cli_connect.c.
    add_executable(test_cli_connect tests/test_cli_connect.c src/cli_connect.c)
    # Terminal QR drawing: the unit test compiles qr_term.c and qrcodegen.c itself.
    add_executable(test_qr_term tests/test_qr_term.c src/qr_term.c third_party/qrcodegen/qrcodegen.c)
    add_executable(test_classifier tests/test_classifier.c src/hybrid/classifier.c)
    add_executable(test_icmp tests/test_icmp.c src/icmp.c)
    # test_reorder_gate exercises src/reorder_gate.h (shared STAMP/RAW/DROP_MTU
    # gate + PTB token bucket, extracted from mqvpn_client.c/mqvpn_server.c) —
    # links reorder_tx.c (for the peek it wraps) + icmp.c (for the PTB send).
    add_executable(test_reorder_gate tests/test_reorder_gate.c src/reorder_tx.c src/icmp.c src/log.c)
    # Re-add decision shared by the desktop path monitors (header only).
    add_executable(test_path_readd tests/test_path_readd.c)
    # Path status log line (header only + the status-name helper).
    add_executable(test_path_line tests/test_path_line.c src/mqvpn_util.c)
    # Library clock on its own (test_clock covers it with xquic's tokens).
    add_executable(test_clock_source tests/test_clock_source.c src/mqvpn_clock.c)
    # Sizes of the structs the getters fill in, per soname (compile-time only).
    add_executable(test_abi_sizes tests/test_abi_sizes.c)
    target_compile_definitions(test_abi_sizes PRIVATE MQVPN_SOVERSION=${MQVPN_SOVERSION})
    set(MQVPN_UNIT_TESTS test_config test_auth test_session test_dns test_route_check test_helper_proc test_flow_sched test_redundant_tx test_dedup_rx test_dgram_fq test_status test_path_state_machine test_path_slot_oracle test_reorder_common test_reorder_tx test_reorder_rx test_reorder_config test_config_bridge test_config_parity test_cli_connect test_qr_term test_classifier test_icmp test_reorder_gate test_path_readd test_path_line test_clock_source test_abi_sizes)

    # test_tcp_lane #include's BOTH src/hybrid/tcp_lane.c AND
    # src/hybrid/tcp_lane_uplink.c (Task 12 split the uplink relay out of
    # tcp_lane.c; the two are one logical module — see
    # src/hybrid/tcp_lane_internal.h) to reach the file-local flow table
    # (mirrors test_reorder_rx's idiom); do NOT also list either .c here (it
    # would compile the TU twice). Gated on MQVPN_HYBRID_TCP_LANE_BUILD since
    # Task 8: tcp_lane.c's accept callback calls real lwIP (tcp_arg/
    # tcp_recv/...), so the test links lwip_core (whose PUBLIC include dirs
    # also supply the lwIP/port headers). classifier.c is linked for the
    # accept-key correspondence test; lwip_glue.c + log.c satisfy lwip_core's
    # port symbols (mqvpn_lwip_platform_diag / sys_now — same trio the
    # microbench links). The test TU itself provides the cli_tcp_lane_open_
    # stream/cli_tcp_lane_h3_close stubs (the real ones live in
    # mqvpn_client.c, not linked here).
    if(MQVPN_HYBRID_TCP_LANE_BUILD)
        add_executable(test_tcp_lane tests/test_tcp_lane.c src/hybrid/classifier.c
                       src/hybrid/lwip_glue.c src/log.c)
        target_link_libraries(test_tcp_lane lwip_core)
        list(APPEND MQVPN_UNIT_TESTS test_tcp_lane)
        add_executable(test_tcp_lane_rto tests/test_tcp_lane_rto.c src/hybrid/classifier.c
                       src/hybrid/lwip_glue.c src/log.c)
        target_link_libraries(test_tcp_lane_rto lwip_core)
        list(APPEND MQVPN_UNIT_TESTS test_tcp_lane_rto)
    endif()

    foreach(t ${MQVPN_UNIT_TESTS})
        target_include_directories(${t} PRIVATE
            ${CMAKE_SOURCE_DIR}/src
            ${CMAKE_SOURCE_DIR}/src/platform/posix
            ${CMAKE_SOURCE_DIR}/src/platform/linux
            ${CMAKE_SOURCE_DIR}/include
        )
        set_target_properties(${t} PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
        add_test(NAME ${t} COMMAND ${t})
    endforeach()

    # UDP GSO TX offload (issue #167): pure syscall/mechanics layer, no xquic
    # dependency. MQVPN_OFFLOAD_TEST_SEAM is wired: it swaps sendmsg/sendmmsg
    # for mqvpn_seam_sendmsg/mqvpn_seam_sendmmsg (defined in
    # tests/test_bind_posix_offload.c), which the fault-injection tests use to
    # force error/short-write/EAGAIN paths deterministically.
    add_executable(test_bind_posix_offload tests/test_bind_posix_offload.c src/bind/posix_offload.c)
    target_compile_definitions(test_bind_posix_offload PRIVATE MQVPN_OFFLOAD_TEST_SEAM)
    target_include_directories(test_bind_posix_offload PRIVATE src include)
    set_target_properties(test_bind_posix_offload PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
    add_test(NAME test_bind_posix_offload COMMAND test_bind_posix_offload)

    # Bundled POSIX bind contract tests. Links the STATIC core like every other
    # core-dependent unit test: the seam-compiled posix.o/posix_offload.o on the
    # command line are the only definitions of mqvpn_bind_posix_* (the archive's
    # copies are never pulled because nothing in the core references them),
    # and mqvpn_log — hidden-visibility in the .so — resolves from log.c.o.
    add_executable(test_bind_posix tests/test_bind_posix.c src/bind/posix.c src/bind/posix_offload.c)
    target_compile_definitions(test_bind_posix PRIVATE MQVPN_OFFLOAD_TEST_SEAM)
    target_link_libraries(test_bind_posix mqvpn_lib ${XQUIC_LIB} ${SSL_LIB} ${CRYPTO_LIB} dl m stdc++)
    target_include_directories(test_bind_posix PRIVATE src include)   # no xquic: the bind is xquic-free
    set_target_properties(test_bind_posix PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
    add_test(NAME test_bind_posix COMMAND test_bind_posix)
    # Exactly ONE capability marker for the whole binary: emitted by the first
    # GSO-allowed ctx, never by the udp_gso = 0 ctxs (Arm-B absence contract).
    # Greps the marker strings ("udp-gso: GSO enabled|unavailable"), not the
    # bare prefix — the sticky-fallback WARN shares the prefix by design and
    # fires in test_server_scope_sticky_state on kernels with UDP_SEGMENT.
    add_test(NAME test_bind_posix_marker_once
             COMMAND sh -c "n=$(${CMAKE_BINARY_DIR}/tests/test_bind_posix 2>&1 | grep -c 'udp-gso: GSO '); [ \"$n\" = 1 ] || { echo \"udp-gso marker count $n, want 1\"; exit 1; }")

    # The same bind over real loopback sockets with no seam — portable, and
    # also built on Darwin, where it is the only test of the bind's non-Linux
    # branch. Links the bind alone: the test stubs the two delivery targets,
    # so no core or xquic is involved.
    add_executable(test_bind_posix_socket tests/test_bind_posix_socket.c
                   src/bind/posix.c src/bind/posix_offload.c src/log.c)
    target_include_directories(test_bind_posix_socket PRIVATE src include)
    set_target_properties(test_bind_posix_socket PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
    add_test(NAME test_bind_posix_socket COMMAND test_bind_posix_socket)

    # The Android platform's reactor (src/platform/android/, platform code:
    # never in MQVPN_LIB_SOURCES) over real loopback sockets, a real
    # unconnected client and the archive's own posix bind — no seam, so the
    # bind sources are not re-listed. Linux only: eventfd.
    add_executable(test_android_reactor tests/test_android_reactor.c
                   src/platform/android/reactor.c)
    target_include_directories(test_android_reactor PRIVATE src include src/platform/android)
    target_link_libraries(test_android_reactor mqvpn_lib ${XQUIC_LIB} ${SSL_LIB} ${CRYPTO_LIB} pthread dl m stdc++)
    set_target_properties(test_android_reactor PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
    add_test(NAME test_android_reactor COMMAND test_android_reactor)

    # Kernel-backed UDP GSO/GRO round trip (issue #167): built WITHOUT
    # MQVPN_OFFLOAD_TEST_SEAM, so every syscall is the real one — this pins
    # the wrapper against the actual kernel rather than the fabricated seam
    # kernel above.
    add_executable(test_udp_gro_kernel tests/test_udp_gro_kernel.c src/bind/posix_offload.c)
    target_include_directories(test_udp_gro_kernel PRIVATE src include)
    set_target_properties(test_udp_gro_kernel PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
    add_test(NAME test_udp_gro_kernel COMMAND test_udp_gro_kernel)

    # TUN offload helpers (GSO split, checksum completion): pure memory
    # functions, no TUN device or root needed.
    add_executable(test_tun_offload tests/test_tun_offload.c src/platform/linux/tun_offload.c)
    target_include_directories(test_tun_offload PRIVATE src include src/platform/posix)
    set_target_properties(test_tun_offload PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
    add_test(NAME test_tun_offload COMMAND test_tun_offload)

    # Darwin platform-twin PATH-stub state machine tests (Task 10), also
    # registered here on Linux: the twins (darwin/dns.c, darwin/routing.c,
    # darwin/killswitch.c) are portable POSIX C except for two Darwin-only
    # fcntl commands, given placeholder values below for this compile only
    # (inert on the real Darwin build, which already has both from
    # <fcntl.h>).
    #   - F_FULLFSYNC (dns.c's durability_flush): has an EINVAL fallback —
    #     any value fcntl() rejects makes durability_flush() fall back to
    #     fsync(), which is the correct and fully exercised behavior here,
    #     so this uses an arbitrary placeholder (1000).
    #   - F_SETNOSIGPIPE (killswitch.c's run_pfctl_stdin SIGPIPE guard): has
    #     NO fallback — a nonzero fcntl() return hard-fails the call before
    #     pfctl is ever forked. Its real Darwin value (73) is not a valid
    #     Linux fcntl command and returns EINVAL there, which would block
    #     every setup_killswitch() call at the first line and make 3 of the
    #     4 killswitch scenarios below unreachable. Defined instead as
    #     F_SETFD (2): a real POSIX fcntl command that always succeeds on a
    #     pipe fd (it just sets FD_CLOEXEC — harmless, since the pipe is
    #     closed before exec() either way), so the intended pfctl call
    #     sequence actually runs on Linux too.
    add_executable(test_dns_state_darwin
        tests/test_dns_state_darwin.c src/platform/darwin/dns.c
        src/platform/posix/dns_common.c src/log.c)
    target_compile_definitions(test_dns_state_darwin PRIVATE F_FULLFSYNC=1000)

    add_executable(test_routing_seq_darwin
        tests/test_routing_seq_darwin.c src/platform/darwin/routing.c
        src/platform/posix/dns_common.c src/log.c)

    add_executable(test_killswitch_rules_darwin
        tests/test_killswitch_rules_darwin.c src/log.c)
    target_compile_definitions(test_killswitch_rules_darwin PRIVATE F_SETNOSIGPIPE=2)

    foreach(t test_dns_state_darwin test_routing_seq_darwin test_killswitch_rules_darwin)
        target_include_directories(${t} PRIVATE
            ${EVENT_INCLUDE_DIR}   # platform_internal.h includes <event2/event.h>
            ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src
            ${CMAKE_SOURCE_DIR}/src/platform/posix
            ${CMAKE_SOURCE_DIR}/src/platform/darwin)
        set_target_properties(${t} PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
        add_test(NAME ${t} COMMAND ${t})
    endforeach()

    # Linux platform-twin PATH-stub state machine tests: same fake_cmd.h
    # harness and scenario shape as the Darwin trio above, pointed at the
    # Linux twins (linux/routing.c drives `ip`, linux/killswitch.c drives
    # iptables/ip6tables — all via fork+execvp, so the PATH-stub idiom
    # ports unchanged). Until now these files were exercised only by the
    # sudo+netns e2e suite.
    add_executable(test_routing_linux
        tests/test_routing_linux.c src/platform/linux/routing.c
        src/platform/posix/dns_common.c src/log.c)
    add_executable(test_killswitch_rules_linux
        tests/test_killswitch_rules_linux.c src/platform/linux/killswitch.c
        src/platform/posix/dns_common.c src/log.c)
    foreach(t test_routing_linux test_killswitch_rules_linux)
        target_include_directories(${t} PRIVATE
            ${EVENT_INCLUDE_DIR}   # platform_internal.h includes <event2/event.h>
            ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src
            ${CMAKE_SOURCE_DIR}/src/platform/posix
            ${CMAKE_SOURCE_DIR}/src/platform/linux)
        set_target_properties(${t} PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
        add_test(NAME ${t} COMMAND ${t})
    endforeach()

    # Control-API command dispatch test. dispatch() is static, so the test
    # #include's control_socket.c directly (test_reorder_rx idiom) and mocks the
    # mqvpn_server_* API — no mqvpn_server.c / xquic linked. libevent is required
    # because the connection handlers in the same TU reference event2; gated on
    # libevent being available (Linux test builds only, never Android).
    if(Libevent_FOUND OR EVENT_LIB)
        add_executable(test_control_socket tests/test_control_socket.c src/log.c src/json_stats.c third_party/yyjson/yyjson.c)
        target_include_directories(test_control_socket PRIVATE
            ${CMAKE_SOURCE_DIR}/src
            ${CMAKE_SOURCE_DIR}/src/platform/linux
            ${CMAKE_SOURCE_DIR}/include
        )
        if(Libevent_FOUND)
            target_link_libraries(test_control_socket libevent::core libevent::extra)
        else()
            target_include_directories(test_control_socket PRIVATE ${EVENT_INCLUDE_DIR})
            target_link_libraries(test_control_socket ${EVENT_LIB})
        endif()
        set_target_properties(test_control_socket PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
        add_test(NAME test_control_socket COMMAND test_control_socket)
    endif()

    # libmqvpn public API test (links libmqvpn + xquic)
    add_executable(test_api tests/test_api.c tests/fake_transport.c)
    target_link_libraries(test_api mqvpn_lib ${XQUIC_LIB} ${SSL_LIB} ${CRYPTO_LIB} dl m stdc++)
    target_include_directories(test_api PRIVATE ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/tests ${XQUIC_INCLUDE_DIR})
    if(MQVPN_HYBRID_TCP_LANE_BUILD)
        # Lets test_api compile the hybrid-only tests (tcp_max_flows
        # pool-bound warn); without it those #ifdef blocks are vacuous.
        target_compile_definitions(test_api PRIVATE MQVPN_HYBRID_TCP_LANE_ENABLED)
    endif()
    set_target_properties(test_api PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
    add_test(NAME test_api COMMAND test_api)

    # Model-based test of the client's path-slot glue: its own copies of
    # mqvpn_client.c (via tests/mbt_client_tu.c, against the scripted fake
    # xquic) and path_state_machine.c, both with asserts on; never mqvpn_lib's.
    set(MBT_LIB_SOURCES ${MQVPN_LIB_SOURCES})
    list(REMOVE_ITEM MBT_LIB_SOURCES src/mqvpn_client.c src/mqvpn_server.c
         src/path_state_machine.c ${CMAKE_SOURCE_DIR}/src/hybrid/tcp_egress.c)
    add_executable(test_path_slot_mbt tests/test_path_slot_mbt.c tests/mbt_client_tu.c
        tests/fake_xquic.c tests/fake_transport.c src/path_state_machine.c
        ${MBT_LIB_SOURCES} ${MQVPN_BIND_SOURCES})
    target_include_directories(test_path_slot_mbt PRIVATE ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/tests ${XQUIC_INCLUDE_DIR}
        ${CMAKE_SOURCE_DIR}/formal/oracle ${CMAKE_SOURCE_DIR}/formal/mbt)
    target_link_libraries(test_path_slot_mbt ${XQUIC_LIB} ${SSL_LIB} ${CRYPTO_LIB}
        pthread dl m stdc++)
    if(MQVPN_HYBRID_TCP_LANE_BUILD)
        target_link_libraries(test_path_slot_mbt lwip_core)
        target_compile_definitions(test_path_slot_mbt PRIVATE MQVPN_HYBRID_TCP_LANE_ENABLED)
    endif()
    target_compile_options(test_path_slot_mbt PRIVATE -UNDEBUG)
    set_target_properties(test_path_slot_mbt PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
    add_test(NAME test_path_slot_mbt COMMAND test_path_slot_mbt)

    # Server API test (links libmqvpn + xquic)
    add_executable(test_server tests/test_server.c tests/fake_transport.c)
    target_link_libraries(test_server mqvpn_lib ${XQUIC_LIB} ${SSL_LIB} ${CRYPTO_LIB} dl m stdc++)
    target_include_directories(test_server PRIVATE ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/tests ${XQUIC_INCLUDE_DIR})
    target_compile_definitions(test_server PRIVATE
        TEST_CERT_FILE="${CMAKE_SOURCE_DIR}/tests/certs/test.crt"
        TEST_KEY_FILE="${CMAKE_SOURCE_DIR}/tests/certs/test.key"
        # DER form of test.crt for the presented-chain assertion. Derived:
        # regenerate with `openssl x509 -in test.crt -outform DER -out test.der`
        # whenever test.crt changes (a stale copy fails the memcmp loudly).
        TEST_CERT_DER_FILE="${CMAKE_SOURCE_DIR}/tests/certs/test.der"
        # Two-tier chain (leaf <- intermediate <- chain-root.der, committed but
        # trusted only where a test says so), generated
        # by tests/certs/gen_chain.sh: pins the leaf-first presented-chain
        # contract and the unknown-issuer path.
        TEST_CHAIN_CERT_FILE="${CMAKE_SOURCE_DIR}/tests/certs/chain-fullchain.crt"
        TEST_CHAIN_KEY_FILE="${CMAKE_SOURCE_DIR}/tests/certs/chain-leaf.key"
        TEST_CHAIN_LEAF_DER_FILE="${CMAKE_SOURCE_DIR}/tests/certs/chain-leaf.der"
        TEST_CHAIN_INTERMEDIATE_DER_FILE="${CMAKE_SOURCE_DIR}/tests/certs/chain-intermediate.der"
        # Self-signed mqvpn-test that expired in 2020 (tests/certs/gen_expired.sh)
        TEST_EXPIRED_CERT_FILE="${CMAKE_SOURCE_DIR}/tests/certs/expired.crt"
        TEST_EXPIRED_KEY_FILE="${CMAKE_SOURCE_DIR}/tests/certs/expired.key"
    )
    set_target_properties(test_server PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
    add_test(NAME test_server COMMAND test_server)

    # Portable core of the Windows certificate verifier (no Win32 headers):
    # the host parser, SAN DER walker and identity match are unit-tested here
    # as well as in the Windows CI job, which also tests the CryptoAPI half.
    add_executable(test_cert_identity tests/test_cert_identity.c src/platform/windows/cert_identity.c)
    target_include_directories(test_cert_identity PRIVATE ${CMAKE_SOURCE_DIR}/src/platform/windows)
    target_compile_definitions(test_cert_identity PRIVATE TEST_CERT_DIR="${CMAKE_SOURCE_DIR}/tests/certs")
    set_target_properties(test_cert_identity PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
    add_test(NAME test_cert_identity COMMAND test_cert_identity)

    # Pre-accept type-confusion DoS regression: drives a raw xquic client with
    # a bogus ALPN at the server to prove an unauthenticated pre-handshake
    # crash cannot recur (xquic-dependent — needs XQUIC_INCLUDE_DIR).
    add_executable(test_server_preaccept_dos tests/test_server_preaccept_dos.c)
    target_link_libraries(test_server_preaccept_dos mqvpn_lib ${XQUIC_LIB} ${SSL_LIB} ${CRYPTO_LIB} dl m stdc++)
    target_include_directories(test_server_preaccept_dos PRIVATE ${CMAKE_SOURCE_DIR}/src ${XQUIC_INCLUDE_DIR})
    target_compile_definitions(test_server_preaccept_dos PRIVATE
        TEST_CERT_FILE="${CMAKE_SOURCE_DIR}/tests/certs/test.crt"
        TEST_KEY_FILE="${CMAKE_SOURCE_DIR}/tests/certs/test.key"
    )
    set_target_properties(test_server_preaccept_dos PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
    add_test(NAME test_server_preaccept_dos COMMAND test_server_preaccept_dos)
    # Passing run finishes in <100ms; a reintroduced type confusion SEGVs and,
    # under ASan's signal handler, can hang instead of exiting — cap it so a
    # regression fails fast rather than stalling the suite for ctest's default.
    set_tests_properties(test_server_preaccept_dos PROPERTIES TIMEOUT 60)

    # Clock of the xquic engines (src/mqvpn_clock.c): token expiry across an
    # upgrade and a reboot, wall-clock steps, the process-wide clock. Calls
    # xquic's private token functions, so it reaches into xquic's source and
    # BoringSSL headers, as SYSTEM directories (not warning-clean under
    # mqvpn's flags).
    add_executable(test_clock tests/test_clock.c)
    target_link_libraries(test_clock mqvpn_lib ${XQUIC_LIB} ${SSL_LIB} ${CRYPTO_LIB} dl m stdc++)
    target_include_directories(test_clock PRIVATE ${CMAKE_SOURCE_DIR}/src ${XQUIC_INCLUDE_DIR})
    target_include_directories(test_clock SYSTEM PRIVATE
        ${CMAKE_SOURCE_DIR}/third_party/xquic
        ${CMAKE_SOURCE_DIR}/third_party/xquic/third_party/boringssl/include)
    target_compile_definitions(test_clock PRIVATE
        TEST_CERT_FILE="${CMAKE_SOURCE_DIR}/tests/certs/test.crt"
        TEST_KEY_FILE="${CMAKE_SOURCE_DIR}/tests/certs/test.key"
    )
    set_target_properties(test_clock PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
    add_test(NAME test_clock COMMAND test_clock)

    # When the paths of a multipath client come up: a client and a server in
    # one process, on in-memory links and a virtual clock (no sockets).
    add_executable(test_path_activation tests/test_path_activation.c)
    target_link_libraries(test_path_activation mqvpn_lib ${XQUIC_LIB} ${SSL_LIB} ${CRYPTO_LIB} dl m stdc++)
    target_include_directories(test_path_activation PRIVATE ${CMAKE_SOURCE_DIR}/src ${XQUIC_INCLUDE_DIR})
    target_compile_definitions(test_path_activation PRIVATE
        TEST_CERT_FILE="${CMAKE_SOURCE_DIR}/tests/certs/test.crt"
        TEST_KEY_FILE="${CMAKE_SOURCE_DIR}/tests/certs/test.key"
    )
    set_target_properties(test_path_activation PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
    add_test(NAME test_path_activation COMMAND test_path_activation)

    # Duplicate CONNECT-IP regression: drives a raw xquic H3 client through a
    # real handshake, then sends a second connect-ip request on the same H3
    # connection, to prove the server rejects it (409) instead of leaking a
    # dangling sessions[] entry (xquic-dependent — needs XQUIC_INCLUDE_DIR).
    add_executable(test_server_double_connectip tests/test_server_double_connectip.c tests/fake_transport.c)
    target_link_libraries(test_server_double_connectip mqvpn_lib ${XQUIC_LIB} ${SSL_LIB} ${CRYPTO_LIB} dl m stdc++)
    target_include_directories(test_server_double_connectip PRIVATE ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/tests ${XQUIC_INCLUDE_DIR})
    target_compile_definitions(test_server_double_connectip PRIVATE
        TEST_CERT_FILE="${CMAKE_SOURCE_DIR}/tests/certs/test.crt"
        TEST_KEY_FILE="${CMAKE_SOURCE_DIR}/tests/certs/test.key"
    )
    set_target_properties(test_server_double_connectip PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
    add_test(NAME test_server_double_connectip COMMAND test_server_double_connectip)
    # A full QUIC handshake + two H3 requests is slower than the pre-accept
    # probe above; 60s matches that test's budget and is generous for a
    # loopback exchange bounded by this test's own pump-loop iteration caps.
    set_tests_properties(test_server_double_connectip PROPERTIES TIMEOUT 60)

    # Scheduler dispatch test (xquic-dependent — needs XQUIC_INCLUDE_DIR)
    add_executable(test_scheduler tests/test_scheduler.c)
    target_link_libraries(test_scheduler mqvpn_lib ${XQUIC_LIB} ${SSL_LIB} ${CRYPTO_LIB} dl m stdc++)
    target_include_directories(test_scheduler PRIVATE ${CMAKE_SOURCE_DIR}/src ${XQUIC_INCLUDE_DIR})
    set_target_properties(test_scheduler PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
    add_test(NAME test_scheduler COMMAND test_scheduler)

    # xquic ABI pin — compile-time only. The one TU allowed to reach into
    # xquic's private src/transport headers, so it can pin the numeric
    # values libmqvpn hardcodes against the real private enum (see
    # tests/test_xquic_abi_pin.c). No xquic link: the _Static_asserts need
    # only declarations. The extra include dirs are the xquic source root
    # (private "src/..."-style includes) and the public header dir.
    add_executable(test_xquic_abi_pin tests/test_xquic_abi_pin.c)
    target_include_directories(test_xquic_abi_pin PRIVATE
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}/third_party/xquic ${XQUIC_INCLUDE_DIR})
    # Pulling in xquic's private transport headers drags internal macros that
    # are not warning-clean under mqvpn's strict/-Werror flags (e.g.
    # xqc_str.h -Wunused-value). This TU has no logic of its own — the
    # _Static_asserts are the whole test — so silence warnings for it only.
    target_compile_options(test_xquic_abi_pin PRIVATE -w)
    set_target_properties(test_xquic_abi_pin PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
    add_test(NAME test_xquic_abi_pin COMMAND test_xquic_abi_pin)

    add_executable(test_conn_settings tests/test_conn_settings.c)
    target_link_libraries(test_conn_settings mqvpn_lib ${XQUIC_LIB} ${SSL_LIB} ${CRYPTO_LIB} dl m stdc++)
    target_include_directories(test_conn_settings PRIVATE ${CMAKE_SOURCE_DIR}/src ${XQUIC_INCLUDE_DIR})
    set_target_properties(test_conn_settings PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
    add_test(NAME test_conn_settings COMMAND test_conn_settings)

    add_executable(test_engine_keys tests/test_engine_keys.c)
    target_link_libraries(test_engine_keys mqvpn_lib ${XQUIC_LIB} ${SSL_LIB} ${CRYPTO_LIB} dl m stdc++
        -Wl,--wrap=xqc_engine_create)
    target_include_directories(test_engine_keys PRIVATE ${CMAKE_SOURCE_DIR}/src ${XQUIC_INCLUDE_DIR})
    set_target_properties(test_engine_keys PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
    add_test(NAME test_engine_keys COMMAND test_engine_keys)

    add_executable(test_pin tests/test_pin.c)
    target_link_libraries(test_pin mqvpn_lib ${XQUIC_LIB} ${SSL_LIB} ${CRYPTO_LIB} dl m stdc++)
    target_include_directories(test_pin PRIVATE ${CMAKE_SOURCE_DIR}/src ${XQUIC_INCLUDE_DIR})
    target_compile_definitions(test_pin PRIVATE TEST_CERT_DIR="${CMAKE_SOURCE_DIR}/tests/certs")
    set_target_properties(test_pin PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
    add_test(NAME test_pin COMMAND test_pin)

    add_executable(test_link tests/test_link.c)
    target_link_libraries(test_link mqvpn_lib ${XQUIC_LIB} ${SSL_LIB} ${CRYPTO_LIB} dl m stdc++)
    target_include_directories(test_link PRIVATE ${CMAKE_SOURCE_DIR}/src ${XQUIC_INCLUDE_DIR})
    set_target_properties(test_link PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
    add_test(NAME test_link COMMAND test_link)

    # --show-link: includes src/show_link.c itself (see the test) to replace its
    # route probe, so the unit is not in the source list. BoringSSL headers are
    # explicit (SYSTEM) so the test cannot pick up a system OpenSSL.
    add_executable(test_show_link tests/test_show_link.c src/qr_term.c third_party/qrcodegen/qrcodegen.c)
    target_link_libraries(test_show_link mqvpn_lib ${XQUIC_LIB} ${SSL_LIB} ${CRYPTO_LIB} dl m stdc++)
    target_include_directories(test_show_link PRIVATE ${CMAKE_SOURCE_DIR}/src ${XQUIC_INCLUDE_DIR})
    target_include_directories(test_show_link SYSTEM PRIVATE
        ${CMAKE_SOURCE_DIR}/third_party/xquic/third_party/boringssl/include)
    target_compile_definitions(test_show_link PRIVATE TEST_CERT_DIR="${CMAKE_SOURCE_DIR}/tests/certs")
    set_target_properties(test_show_link PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
    add_test(NAME test_show_link COMMAND test_show_link)

    # Every config key reaches the cfg the CLI hands to the platform. The test
    # includes src/config.c and src/main.c to reach the key table and main.c's
    # file-local steps, and defines the platform entry points itself.
    add_executable(test_cli_cfg tests/test_cli_cfg.c src/cli_connect.c
        src/platform/common/log_file.c)
    target_link_libraries(test_cli_cfg mqvpn_lib ${XQUIC_LIB} ${SSL_LIB} ${CRYPTO_LIB} dl m stdc++)
    target_include_directories(test_cli_cfg PRIVATE ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/src/platform/linux ${CMAKE_SOURCE_DIR}/src/platform/posix
        ${CMAKE_SOURCE_DIR}/src/platform/common
        ${CMAKE_SOURCE_DIR}/include ${XQUIC_INCLUDE_DIR})
    set_target_properties(test_cli_cfg PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
    add_test(NAME test_cli_cfg COMMAND test_cli_cfg)

    add_executable(test_cert_decision tests/test_cert_decision.c)
    target_link_libraries(test_cert_decision mqvpn_lib ${XQUIC_LIB} ${SSL_LIB} ${CRYPTO_LIB} dl m stdc++)
    target_include_directories(test_cert_decision PRIVATE ${CMAKE_SOURCE_DIR}/src ${XQUIC_INCLUDE_DIR})
    target_compile_definitions(test_cert_decision PRIVATE TEST_CERT_DIR="${CMAKE_SOURCE_DIR}/tests/certs")
    set_target_properties(test_cert_decision PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
    add_test(NAME test_cert_decision COMMAND test_cert_decision)

    # Server-side mqvpn-tcp dispatch test (real xquic engine, gated on the
    # server-side egress being built — see SVR_STREAM_ROLE_CONNECT_TCP).
    if(MQVPN_HYBRID_TCP_EGRESS_BUILD)
        add_executable(test_tcp_egress tests/test_tcp_egress.c)
        target_link_libraries(test_tcp_egress mqvpn_lib ${XQUIC_LIB} ${SSL_LIB} ${CRYPTO_LIB} dl m stdc++)
        target_include_directories(test_tcp_egress PRIVATE ${CMAKE_SOURCE_DIR}/src ${XQUIC_INCLUDE_DIR})
        target_compile_definitions(test_tcp_egress PRIVATE
            TEST_CERT_FILE="${CMAKE_SOURCE_DIR}/tests/certs/test.crt"
            TEST_KEY_FILE="${CMAKE_SOURCE_DIR}/tests/certs/test.key"
        )
        set_target_properties(test_tcp_egress PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
        add_test(NAME test_tcp_egress COMMAND test_tcp_egress)
    endif()

    # CLI argv overflow shell test (runs the built mqvpn binary)
    add_test(NAME test_cli_path_argv
        COMMAND bash ${CMAKE_SOURCE_DIR}/tests/test_cli_path_argv.sh $<TARGET_FILE:mqvpn>)

    add_test(NAME test_cli_config
        COMMAND bash ${CMAKE_SOURCE_DIR}/tests/test_cli_config.sh $<TARGET_FILE:mqvpn>)
    add_test(NAME test_cli_connect_sh
        COMMAND bash ${CMAKE_SOURCE_DIR}/tests/test_cli_connect.sh $<TARGET_FILE:mqvpn>)
    add_test(NAME test_nat_config
        COMMAND bash ${CMAKE_SOURCE_DIR}/tests/test_nat_config.sh
            $<TARGET_FILE:mqvpn-nat-config> ${CMAKE_SOURCE_DIR}/scripts/mqvpn-server-nat.sh)
    add_test(NAME test_server_info
        COMMAND bash ${CMAKE_SOURCE_DIR}/tests/test_server_info.sh
            ${CMAKE_SOURCE_DIR}/scripts/mqvpn-server-info.sh)

    # Exit-at-CLOSED shell test (runs the built mqvpn binary). Needs no root,
    # no server and no TUN — the client reaches CLOSED on a handshake that is
    # abandoned — so it runs here rather than in the sudo+netns suite. ~7s.
    add_test(NAME test_cli_closed_exits
        COMMAND bash ${CMAKE_SOURCE_DIR}/tests/test_cli_closed_exits.sh $<TARGET_FILE:mqvpn>)

    # Guard: every tests/test_*.c using bare assert() must #undef NDEBUG,
    # since CI also runs ctest on a Release (-DNDEBUG) build.
    add_test(NAME test_ndebug_guard
        COMMAND bash ${CMAKE_SOURCE_DIR}/tests/check_ndebug_guard.sh ${CMAKE_SOURCE_DIR}/tests)
endif()

# ---------- Install ----------
# Each rule needs a COMPONENT: CPack drops an untagged file from all three debs.
install(TARGETS mqvpn DESTINATION bin COMPONENT runtime)
if(NOT ANDROID_CROSS_COMPILE)
    install(TARGETS mqvpnctl DESTINATION bin COMPONENT runtime)
endif()
# No libmqvpn.a: it needs lwIP and BoringSSL archives that no deb ships.
install(TARGETS mqvpn_shared LIBRARY DESTINATION lib COMPONENT runtime NAMELINK_SKIP)
# NAMELINK_COMPONENT needs CMake 3.12; the minimum here is 3.10.
install(TARGETS mqvpn_shared LIBRARY DESTINATION lib COMPONENT dev NAMELINK_ONLY)
# Bundle xquic shared library (no standalone deb exists)
if(XQUIC_BUILD_DIR)
    if(IS_ABSOLUTE "${XQUIC_BUILD_DIR}")
        set(_XQUIC_BUILD_ABS "${XQUIC_BUILD_DIR}")
    else()
        get_filename_component(_XQUIC_BUILD_ABS
            "${CMAKE_BINARY_DIR}/${XQUIC_BUILD_DIR}" REALPATH)
    endif()
    install(FILES ${_XQUIC_BUILD_ABS}/libxquic.so DESTINATION lib COMPONENT runtime)
endif()
install(FILES include/libmqvpn.h include/mqvpn_bind_posix.h DESTINATION include
    COMPONENT dev)
configure_file(systemd/mqvpn-server.service.in
    ${CMAKE_BINARY_DIR}/systemd/mqvpn-server.service @ONLY)
configure_file(systemd/mqvpn-client@.service.in
    ${CMAKE_BINARY_DIR}/systemd/mqvpn-client@.service @ONLY)
install(FILES ${CMAKE_BINARY_DIR}/systemd/mqvpn-client@.service
    DESTINATION lib/systemd/system COMPONENT runtime)
install(FILES ${CMAKE_BINARY_DIR}/systemd/mqvpn-server.service
    DESTINATION lib/systemd/system COMPONENT server)
# Resident client for a desktop GUI; not enabled by the package.
configure_file(systemd/mqvpn-desktop.service.in
    ${CMAKE_BINARY_DIR}/systemd/mqvpn-desktop.service @ONLY)
install(FILES ${CMAKE_BINARY_DIR}/systemd/mqvpn-desktop.service
    DESTINATION lib/systemd/system COMPONENT runtime)
install(FILES packaging/desktop/desktop-linux.conf
    DESTINATION share/mqvpn RENAME desktop.conf COMPONENT runtime)
install(FILES packaging/sysusers.d/mqvpn.conf
    DESTINATION lib/sysusers.d COMPONENT runtime)
install(FILES systemd/client.conf.example systemd/client.json.example
    DESTINATION /etc/mqvpn COMPONENT runtime)
install(FILES systemd/server.conf.example systemd/server.json.example
    DESTINATION /etc/mqvpn COMPONENT server)
# mqvpn-server-nat.sh runs mqvpn-nat-config from its own directory.
install(PROGRAMS scripts/mqvpn-server-nat.sh
        DESTINATION lib/mqvpn COMPONENT server)
install(TARGETS mqvpn-nat-config DESTINATION lib/mqvpn COMPONENT server)
install(PROGRAMS scripts/mqvpn-server-setup.sh
        DESTINATION lib/mqvpn RENAME mqvpn-server-setup COMPONENT server)
install(PROGRAMS scripts/mqvpn-server-info.sh
        DESTINATION bin RENAME mqvpn-server-info COMPONENT server)

# Bundle the project license and NOTICE in /usr/share/doc/<package>/ inside
# each generated deb (and any tarball that runs `cmake --install`). Required by
# Apache-2.0 §4(a) for binary redistributions.
install(FILES
    "${CMAKE_SOURCE_DIR}/LICENSE"
    "${CMAKE_SOURCE_DIR}/NOTICE"
    DESTINATION share/doc/mqvpn COMPONENT runtime)
install(FILES
    "${CMAKE_SOURCE_DIR}/LICENSE"
    "${CMAKE_SOURCE_DIR}/NOTICE"
    DESTINATION share/doc/mqvpn-server COMPONENT server)
install(FILES
    "${CMAKE_SOURCE_DIR}/LICENSE"
    "${CMAKE_SOURCE_DIR}/NOTICE"
    DESTINATION share/doc/mqvpn-dev COMPONENT dev)
install(FILES packaging/server/README.Debian
    DESTINATION share/doc/mqvpn-server COMPONENT server)

# Policy §12.7: NEWS.Debian ships compressed; -n keeps the deb reproducible.
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${CMAKE_SOURCE_DIR}/packaging/NEWS.Debian")
file(MAKE_DIRECTORY "${CMAKE_BINARY_DIR}/packaging")
execute_process(COMMAND gzip -9n -c "${CMAKE_SOURCE_DIR}/packaging/NEWS.Debian"
    OUTPUT_FILE "${CMAKE_BINARY_DIR}/packaging/NEWS.Debian.gz"
    RESULT_VARIABLE _news_gzip_result)
if(NOT _news_gzip_result EQUAL 0)
    message(FATAL_ERROR "gzip of packaging/NEWS.Debian failed: ${_news_gzip_result}")
endif()
install(FILES "${CMAKE_BINARY_DIR}/packaging/NEWS.Debian.gz"
    DESTINATION share/doc/mqvpn COMPONENT runtime)

# Bundle third-party LICENSE files for components statically/dynamically
# linked into the shipped binaries (xquic, BoringSSL). libevent is a system
# dependency (apt install libevent-dev) on Linux, so its LICENSE is not
# bundled here. Wintun is Windows-only.
#
# OPTIONAL: CI jobs that exercise install rules without checking out the
# xquic submodule (e.g., ci.yml systemd-test) skip these silently. Release
# jobs check out submodules; release.yml's "Verify license files in deb"
# step confirms presence post-build.
install(FILES
    "${CMAKE_SOURCE_DIR}/third_party/xquic/LICENSE"
    DESTINATION share/doc/mqvpn/third-party RENAME xquic.txt
    COMPONENT runtime OPTIONAL)
install(FILES
    "${CMAKE_SOURCE_DIR}/third_party/xquic/third_party/boringssl/LICENSE"
    DESTINATION share/doc/mqvpn/third-party RENAME boringssl.txt
    COMPONENT runtime OPTIONAL)
install(FILES
    "${CMAKE_SOURCE_DIR}/third_party/qrcodegen/LICENSE"
    DESTINATION share/doc/mqvpn/third-party RENAME qrcodegen.txt
    COMPONENT runtime OPTIONAL)
# lwIP is statically linked only when the hybrid TCP lane is built in.
if(MQVPN_HYBRID_TCP_LANE_BUILD)
    install(FILES
        "${CMAKE_SOURCE_DIR}/third_party/lwip/LICENSE"
        DESTINATION share/doc/mqvpn/third-party RENAME lwip.txt
        COMPONENT runtime OPTIONAL)
endif()

# ---------- CPack deb packaging (only when dpkg is available) ----------
# First release whose mqvpn deb has no server or dev files. Must be a literal
# above every released pre-split deb version (0.19.2), never ${PROJECT_VERSION}.
set(MQVPN_DEB_SPLIT_VERSION "0.19.3")

find_program(DPKG_CMD dpkg)
if(DPKG_CMD)
    execute_process(COMMAND ${DPKG_CMD} --print-architecture
        OUTPUT_VARIABLE DPKG_ARCH OUTPUT_STRIP_TRAILING_WHITESPACE)

    set(CPACK_GENERATOR "DEB")
    set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
    set(CPACK_DEBIAN_PACKAGE_ARCHITECTURE "${DPKG_ARCH}")
    set(CPACK_DEBIAN_PACKAGE_MAINTAINER "mp0rta")
    set(CPACK_DEBIAN_PACKAGE_HOMEPAGE "https://github.com/mp0rta/mqvpn")
    set(CPACK_DEBIAN_PACKAGE_SECTION "net")
    # Policy modes: 0755 for maintainer scripts, 0644 for templates.
    set(CPACK_DEBIAN_PACKAGE_CONTROL_STRICT_PERMISSION TRUE)

    set(CPACK_DEB_COMPONENT_INSTALL ON)
    set(CPACK_COMPONENTS_ALL runtime server dev)

    set(CPACK_DEBIAN_RUNTIME_PACKAGE_NAME "mqvpn")
    set(CPACK_DEBIAN_RUNTIME_FILE_NAME "mqvpn_${PROJECT_VERSION}_${DPKG_ARCH}.deb")
    set(CPACK_DEBIAN_RUNTIME_PACKAGE_SHLIBDEPS ON)
    # Not Recommends: apt installs those by default, and this one starts a server.
    set(CPACK_DEBIAN_RUNTIME_PACKAGE_SUGGESTS "mqvpn-server")
    set(CPACK_DEBIAN_RUNTIME_DESCRIPTION
        "Multipath QUIC VPN using MASQUE CONNECT-IP (RFC 9484)")
    configure_file(packaging/postinst ${CMAKE_BINARY_DIR}/packaging/postinst @ONLY)
    set(CPACK_DEBIAN_RUNTIME_PACKAGE_CONTROL_EXTRA
        "${CMAKE_BINARY_DIR}/packaging/postinst;${CMAKE_SOURCE_DIR}/packaging/postrm")

    set(CPACK_DEBIAN_SERVER_PACKAGE_NAME "mqvpn-server")
    set(CPACK_DEBIAN_SERVER_FILE_NAME "mqvpn-server_${PROJECT_VERSION}_${DPKG_ARCH}.deb")
    set(CPACK_DEBIAN_SERVER_PACKAGE_SHLIBDEPS ON)
    # >= and not =: without an apt repo, admins upgrade the debs one at a time.
    set(CPACK_DEBIAN_SERVER_PACKAGE_DEPENDS
        "mqvpn (>= ${PROJECT_VERSION}), init-system-helpers (>= 1.51), systemd, openssl, iproute2, iptables, procps")
    set(CPACK_DEBIAN_SERVER_PACKAGE_PREDEPENDS "debconf (>= 0.5) | debconf-2.0")
    set(CPACK_DEBIAN_SERVER_PACKAGE_BREAKS "mqvpn (<< ${MQVPN_DEB_SPLIT_VERSION}~)")
    set(CPACK_DEBIAN_SERVER_PACKAGE_REPLACES "mqvpn (<< ${MQVPN_DEB_SPLIT_VERSION}~)")
    set(CPACK_DEBIAN_SERVER_DESCRIPTION
        "Multipath QUIC VPN server (systemd unit, NAT helper, TLS/PSK bootstrap)")
    set(CPACK_DEBIAN_SERVER_PACKAGE_CONTROL_EXTRA
        "${CMAKE_SOURCE_DIR}/packaging/server/postinst;${CMAKE_SOURCE_DIR}/packaging/server/prerm;${CMAKE_SOURCE_DIR}/packaging/server/postrm;${CMAKE_SOURCE_DIR}/packaging/server/templates;${CMAKE_SOURCE_DIR}/packaging/server/config")

    set(CPACK_DEBIAN_DEV_PACKAGE_NAME "mqvpn-dev")
    set(CPACK_DEBIAN_DEV_FILE_NAME "mqvpn-dev_${PROJECT_VERSION}_${DPKG_ARCH}.deb")
    set(CPACK_DEBIAN_DEV_PACKAGE_SECTION "libdevel")
    set(CPACK_DEBIAN_DEV_PACKAGE_SHLIBDEPS OFF)
    # The headers must match the libmqvpn.so.4 that the symlink points to.
    set(CPACK_DEBIAN_DEV_PACKAGE_DEPENDS "mqvpn (= ${PROJECT_VERSION})")
    set(CPACK_DEBIAN_DEV_PACKAGE_BREAKS "mqvpn (<< ${MQVPN_DEB_SPLIT_VERSION}~)")
    set(CPACK_DEBIAN_DEV_PACKAGE_REPLACES "mqvpn (<< ${MQVPN_DEB_SPLIT_VERSION}~)")
    set(CPACK_DEBIAN_DEV_DESCRIPTION
        "Multipath QUIC VPN library: development files (headers, libmqvpn.so link)")

    include(CPack)
endif()

endif() # WIN32 / APPLE / Linux

# ---------- Management IPC tests (Linux, macOS) ----------
if(NOT WIN32 AND BUILD_TESTING)
    # Management IPC unit tests (POSIX desktop) and the helpers driven by
    # scripts/ci_e2e/run_client_mgmt_ipc_test.sh (no add_test for those: the
    # script is the test). test_mgmt_listen #includes the production listener
    # and intercepts listen(); test_mgmt_conn creates its own listener.
    add_executable(test_cmp_error tests/test_cmp_error.c src/common/ipc/cmp_error.c)
    add_executable(test_cmp_endpoint tests/test_cmp_endpoint.c src/common/ipc/cmp_endpoint.c)
    add_executable(test_ctl_rpc tests/test_ctl_rpc.c src/cli/ctl_rpc.c src/cli/ctl_sock_posix.c
                   src/cli/ctl_session.c src/cli/ctl_cmd_version.c
                   src/common/ipc/cmp_error.c third_party/yyjson/yyjson.c)
    add_executable(test_mgmt_dispatch tests/test_mgmt_dispatch.c third_party/yyjson/yyjson.c)
    target_link_libraries(test_mgmt_dispatch mqvpn_mgmt)
    add_executable(test_mgmt_session tests/test_mgmt_session.c third_party/yyjson/yyjson.c)
    target_link_libraries(test_mgmt_session mqvpn_mgmt)
    add_executable(test_mgmt_status tests/test_mgmt_status.c third_party/yyjson/yyjson.c)
    target_link_libraries(test_mgmt_status mqvpn_mgmt)
    add_executable(test_mgmt_paths tests/test_mgmt_paths.c third_party/yyjson/yyjson.c)
    target_link_libraries(test_mgmt_paths mqvpn_mgmt)
    add_executable(test_mgmt_stats tests/test_mgmt_stats.c third_party/yyjson/yyjson.c)
    target_link_libraries(test_mgmt_stats mqvpn_mgmt)
    add_executable(test_mgmt_events tests/test_mgmt_events.c third_party/yyjson/yyjson.c)
    target_link_libraries(test_mgmt_events mqvpn_mgmt)
    add_executable(test_mgmt_obs tests/test_mgmt_obs.c src/platform/common/mgmt_obs.c
        src/mqvpn_util.c third_party/yyjson/yyjson.c)
    target_link_libraries(test_mgmt_obs mqvpn_mgmt)
    add_executable(test_mgmt_provider_common tests/test_mgmt_provider_common.c
        src/platform/common/mgmt_provider_common.c src/platform/common/mgmt_obs.c)
    target_link_libraries(test_mgmt_provider_common mqvpn_mgmt mqvpn_lib ${XQUIC_LIB}
        ${SSL_LIB} ${CRYPTO_LIB})
    if(APPLE) # dl/m are in libSystem; libc++ only
        target_link_libraries(test_mgmt_provider_common c++)
    else()
        target_link_libraries(test_mgmt_provider_common dl m stdc++)
    endif()
    add_executable(test_mgmt_conn tests/test_mgmt_conn.c src/platform/common/mgmt_conn.c
        src/log.c third_party/yyjson/yyjson.c)
    target_link_libraries(test_mgmt_conn mqvpn_mgmt ${EVENT_LIB})
    add_executable(test_session_ctl tests/test_session_ctl.c
        src/platform/common/session_ctl.c src/platform/common/mgmt_obs.c
        src/mqvpn_util.c src/log.c third_party/yyjson/yyjson.c)
    target_link_libraries(test_session_ctl mqvpn_mgmt ${EVENT_LIB})
    add_executable(test_mgmt_listen tests/test_mgmt_listen.c tests/test_mgmt_listen_real.c src/log.c)
    # Windows SocketGroup verdict (portable C)
    add_executable(test_mgmt_group tests/test_mgmt_group.c src/platform/windows/mgmt_group.c)
    target_include_directories(test_mgmt_group PRIVATE ${CMAKE_SOURCE_DIR}/src/platform/windows)
    set_target_properties(test_mgmt_group PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
    add_test(NAME test_mgmt_group COMMAND test_mgmt_group)
    # Log-file sink and its rotation (the same test runs on Windows)
    add_executable(test_log_file tests/test_log_file.c src/platform/common/log_file.c src/log.c)
    target_include_directories(test_log_file PRIVATE ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/src/platform/common)
    set_target_properties(test_log_file PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
    add_test(NAME test_log_file COMMAND test_log_file)
    add_executable(mgmt_endpoint_host tests/mgmt_endpoint_host.c
        src/platform/common/mgmt_conn.c src/platform/posix/mgmt_listen.c
        src/log.c third_party/yyjson/yyjson.c)
    target_link_libraries(mgmt_endpoint_host mqvpn_mgmt ${EVENT_LIB})
    add_executable(mgmt_raw_client tests/mgmt_raw_client.c src/cli/ctl_sock_posix.c)
    foreach(t test_cmp_error test_cmp_endpoint test_ctl_rpc test_mgmt_dispatch test_mgmt_session test_mgmt_status test_mgmt_paths test_mgmt_stats test_mgmt_events test_mgmt_obs test_mgmt_provider_common test_mgmt_conn
              test_session_ctl test_mgmt_listen mgmt_endpoint_host mgmt_raw_client)
        target_include_directories(${t} PRIVATE
            ${EVENT_INCLUDE_DIR}
            ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src
            ${CMAKE_SOURCE_DIR}/src/platform/common
            ${CMAKE_SOURCE_DIR}/src/platform/posix
            ${CMAKE_SOURCE_DIR}/src/cli ${CMAKE_SOURCE_DIR}/src/common/ipc)
        set_target_properties(${t} PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)
    endforeach()
    foreach(t test_cmp_error test_cmp_endpoint test_ctl_rpc test_mgmt_dispatch test_mgmt_session test_mgmt_status test_mgmt_paths test_mgmt_stats test_mgmt_events test_mgmt_obs test_mgmt_provider_common test_mgmt_conn
              test_session_ctl test_mgmt_listen)
        add_test(NAME ${t} COMMAND ${t})
    endforeach()
endif()

endif() # NOT ANDROID_CROSS_COMPILE

# Configure-time gate, evaluated after every target_link_libraries(mqvpnctl ...):
# the link list may name only system libraries.
if(NOT ANDROID_CROSS_COMPILE)
    get_target_property(_ctl_libs mqvpnctl LINK_LIBRARIES)
    if(_ctl_libs MATCHES "mqvpn_lib|xquic|event")
        message(FATAL_ERROR "mqvpnctl must not link libmqvpn, xquic or libevent: ${_ctl_libs}")
    endif()
endif()

# Same gate for the protocol core (LINK_LIBRARIES is the direct list; a
# target_link_libraries(mqvpn_mgmt ...) anywhere above is already visible here).
if(TARGET mqvpn_mgmt)
    get_target_property(_mgmt_libs mqvpn_mgmt LINK_LIBRARIES)
    if(_mgmt_libs MATCHES "mqvpn_lib|xquic|event")
        message(FATAL_ERROR "mqvpn_mgmt must not link libmqvpn, xquic or libevent: ${_mgmt_libs}")
    endif()
endif()
