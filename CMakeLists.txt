cmake_minimum_required(VERSION 3.20)

# ── Static linking option (must be before project() for MSVC CRT selection) ───
option(STATIC_BUILD "Build a static binary (Linux, macOS, and Windows)" OFF)

if(STATIC_BUILD AND WIN32)
    # Always the static RELEASE CRT (/MT), in Debug too. The third-party deps
    # (mbedtls/unicorn/curl via ExternalProject) are always built Release (/MT),
    # so a Debug app on /MTd would drag in the release libcmt and fail to resolve
    # the debug-heap symbols (_malloc_dbg, _CrtDbgReport, …) its debug STL needs.
    # Matching /MT in both configs lets Debug link; it still builds unoptimised
    # with /Zi debug info, only without the debug-CRT heap tracking.
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded" CACHE STRING "")
    message(STATUS "MSVC static CRT (MultiThreaded /MT, both configs) selected")
    # Must be set before find_package so vcpkg resolves static libraries
    if(NOT DEFINED VCPKG_TARGET_TRIPLET)
        set(VCPKG_TARGET_TRIPLET "x64-windows-static" CACHE STRING "vcpkg triplet")
        message(STATUS "vcpkg triplet set to x64-windows-static")
    endif()
endif()

project(ipatool VERSION 1.3.7 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# MinGW (Ninja/Makefiles) needs the RC language enabled explicitly to compile
# binary_resources.rc via windres; the VS generator handles .rc on its own.
if(MINGW)
    enable_language(RC)
endif()

if(STATIC_BUILD AND NOT WIN32)
    message(STATUS "Static build enabled — will build curl from source")
    set(BUILD_SHARED_LIBS OFF)

    include(ExternalProject)

    if(CMAKE_VERSION VERSION_GREATER_EQUAL "3.24")
        set(_ep_timestamp_opt DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
    else()
        set(_ep_timestamp_opt "")
    endif()

    # TLS backend for the static curl is mbedTLS (tiny, trivial to build from
    # source — no OpenSSL). Built here for BOTH Linux and macOS so the dependency
    # is identical everywhere, then fed to curl's configure. The app's own crypto
    # (AES-GCM / SHA-256 / MD5 / PBKDF2 / RNG) uses the same libmbedcrypto, so
    # OpenSSL is gone entirely. Override the version with -DMBEDTLS_VERSION=<x.y.z>.
    # 4.x: crypto moved to TF-PSA-Crypto and legacy APIs went PSA-only (our
    # aes/sha2/protect use the PSA backend under MBEDTLS_VERSION_MAJOR>=4). 4.x
    # still installs compat-named static libs (libmbedtls/libmbedx509/
    # libmbedcrypto), so curl's --with-mbedtls and the byproducts below are
    # unchanged. Avoid 4.1.0 (TLS 1.2 regression vs curl, mbedtls#10668); needs
    # the curl bump below (>= 8.17 understands 4.x).
    # 4.3.0 (Nov 2026): security release — fixes several certificate-verification
    # CVEs that matter to us as a TLS client (SAN type confusion in cert verify
    # CVE-2026-90470, strict name matching in revocation CVE-2026-116462,
    # mbedtls_x509_dn_gets non-NUL-terminated output CVE-2026-115489), plus a
    # cross-SNI resumption client-auth bypass and a PKCS5/PKCS12 unbounded-
    # iteration DoS. curl's own fuzzing infra moved to 4.3.0, so no regression.
    set(MBEDTLS_VERSION "4.3.0" CACHE STRING
        "mbedTLS version to build from source for the static build")
    set(_mbedtls_cmake_args
        -DCMAKE_INSTALL_PREFIX=<INSTALL_DIR>
        -DCMAKE_BUILD_TYPE=Release
        -DENABLE_TESTING=OFF
        -DENABLE_PROGRAMS=OFF
        -DUSE_SHARED_MBEDTLS_LIBRARY=OFF
        -DUSE_STATIC_MBEDTLS_LIBRARY=ON
        # mbedTLS builds with -Werror by default; GCC 15 added
        # -Wunterminated-string-initialization which trips its TLS1.3 label tables.
        # Don't treat warnings as errors for the dependency build.
        -DMBEDTLS_FATAL_WARNINGS=OFF
        -DCMAKE_POSITION_INDEPENDENT_CODE=ON)
    if(APPLE)
        if(CMAKE_OSX_ARCHITECTURES)
            list(APPEND _mbedtls_cmake_args -DCMAKE_OSX_ARCHITECTURES=${CMAKE_OSX_ARCHITECTURES})
        endif()
        if(DEFINED CMAKE_OSX_DEPLOYMENT_TARGET AND CMAKE_OSX_DEPLOYMENT_TARGET)
            list(APPEND _mbedtls_cmake_args -DCMAKE_OSX_DEPLOYMENT_TARGET=${CMAKE_OSX_DEPLOYMENT_TARGET})
        endif()
    endif()
    message(STATUS "Static build will compile mbedTLS ${MBEDTLS_VERSION} from source")
    ExternalProject_Add(mbedtls_static
        URL https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-${MBEDTLS_VERSION}/mbedtls-${MBEDTLS_VERSION}.tar.bz2
        ${_ep_timestamp_opt}
        # Enable the threading layer (pthread mutexes) so mbedTLS/PSA is safe to
        # use from several threads at once. The parallel chunk downloader runs 4
        # worker threads, each doing its own TLS handshake/reads (curl's mbedTLS
        # backend) and PSA md5 — and in 4.x the TLS stack itself calls into PSA,
        # whose global key store / RNG is only mutex-protected when
        # MBEDTLS_THREADING_C is set. Without it, concurrent workers race on that
        # global state and crash intermittently (most visibly on small files,
        # where all workers start their handshakes at once). In 4.x these options
        # live in tf-psa-crypto's crypto_config.h, toggled via its config.py.
        # Requires python3 at build time; pthread is already linked by the app.
        PATCH_COMMAND python3 <SOURCE_DIR>/tf-psa-crypto/scripts/config.py set MBEDTLS_THREADING_C
              COMMAND python3 <SOURCE_DIR>/tf-psa-crypto/scripts/config.py set MBEDTLS_THREADING_PTHREAD
        CMAKE_ARGS ${_mbedtls_cmake_args}
        BUILD_BYPRODUCTS
            <INSTALL_DIR>/lib/libmbedtls.a
            <INSTALL_DIR>/lib/libmbedx509.a
            <INSTALL_DIR>/lib/libmbedcrypto.a
    )
    ExternalProject_Get_Property(mbedtls_static INSTALL_DIR)
    set(MBEDTLS_INSTALL_DIR "${INSTALL_DIR}")
    set(_curl_tls_flag  --with-mbedtls=${MBEDTLS_INSTALL_DIR})
    set(MBEDTLS_LIB_TLS    "${MBEDTLS_INSTALL_DIR}/lib/libmbedtls.a")
    set(MBEDTLS_LIB_X509   "${MBEDTLS_INSTALL_DIR}/lib/libmbedx509.a")
    set(MBEDTLS_LIB_CRYPTO "${MBEDTLS_INSTALL_DIR}/lib/libmbedcrypto.a")
    message(STATUS "Static curl build will use mbedTLS at: ${MBEDTLS_INSTALL_DIR}")

    if(APPLE)
        # ── minizip from source (macOS static) ───────────────────────────────
        # Same story as OpenSSL: Homebrew's libminizip.a is built for the build
        # machine's macOS. The project uses the *classic* minizip API
        # (<minizip/zip.h>, zipOpen/unzOpen/…), which is just three C files in
        # zlib's contrib/minizip. Compile them ourselves for the exact arch +
        # deployment target against the system libz, and install headers under
        # include/minizip/ so the existing #include <minizip/zip.h> resolves.
        set(ZLIB_VERSION "1.3.1" CACHE STRING
            "zlib version whose contrib/minizip is built for the macOS static build")

        set(_mz_archflags "")
        foreach(_a ${CMAKE_OSX_ARCHITECTURES})
            list(APPEND _mz_archflags -arch ${_a})
        endforeach()
        set(_mz_minflag "")
        if(DEFINED CMAKE_OSX_DEPLOYMENT_TARGET AND CMAKE_OSX_DEPLOYMENT_TARGET)
            set(_mz_minflag -mmacosx-version-min=${CMAKE_OSX_DEPLOYMENT_TARGET})
        endif()

        message(STATUS "Static build will compile minizip (zlib ${ZLIB_VERSION} contrib) from source")
        ExternalProject_Add(minizip_static
            URL https://github.com/madler/zlib/archive/refs/tags/v${ZLIB_VERSION}.tar.gz
            ${_ep_timestamp_opt}
            CONFIGURE_COMMAND ""
            BUILD_IN_SOURCE 1
            BUILD_COMMAND
                    cc ${_mz_archflags} ${_mz_minflag} -O2 -I<SOURCE_DIR> -I<SOURCE_DIR>/contrib/minizip -c contrib/minizip/ioapi.c -o ioapi.o
            COMMAND cc ${_mz_archflags} ${_mz_minflag} -O2 -I<SOURCE_DIR> -I<SOURCE_DIR>/contrib/minizip -c contrib/minizip/zip.c   -o zip.o
            COMMAND cc ${_mz_archflags} ${_mz_minflag} -O2 -I<SOURCE_DIR> -I<SOURCE_DIR>/contrib/minizip -c contrib/minizip/unzip.c -o unzip.o
            COMMAND ar rcs libminizip.a ioapi.o zip.o unzip.o
            INSTALL_COMMAND ${CMAKE_COMMAND} -E make_directory <INSTALL_DIR>/lib
            COMMAND ${CMAKE_COMMAND} -E make_directory <INSTALL_DIR>/include/minizip
            COMMAND ${CMAKE_COMMAND} -E copy <SOURCE_DIR>/libminizip.a          <INSTALL_DIR>/lib/libminizip.a
            # Whole contrib/minizip: the public headers pull in different private
            # ones per version (1.3.2's ioapi.h needs ints.h, 1.3.1 has none).
            COMMAND ${CMAKE_COMMAND} -E copy_directory <SOURCE_DIR>/contrib/minizip <INSTALL_DIR>/include/minizip
        )
        ExternalProject_Get_Property(minizip_static INSTALL_DIR)
        set(MZIP_INSTALL_DIR "${INSTALL_DIR}")
    endif()

    # curl's configure is a separate autotools build invoked via
    # ExternalProject_Add — it knows nothing about CMAKE_OSX_DEPLOYMENT_TARGET,
    # so without an explicit -mmacosx-version-min, its .o files default to
    # whatever SDK version the BUILD machine happens to have, which can be
    # newer than what CMAKE_OSX_DEPLOYMENT_TARGET asked for. That mismatch
    # produces "object file was built for newer macOS version" linker warnings
    # and can make the binary refuse to load on an older macOS test machine
    # even though the rest of the project correctly targeted the older OS.
    set(_curl_cflags "-fPIC")
    if(APPLE AND DEFINED CMAKE_OSX_DEPLOYMENT_TARGET AND CMAKE_OSX_DEPLOYMENT_TARGET)
        set(_curl_cflags "${_curl_cflags} -mmacosx-version-min=${CMAKE_OSX_DEPLOYMENT_TARGET}")
        message(STATUS "Static curl build will target macOS ${CMAKE_OSX_DEPLOYMENT_TARGET}+")
    endif()

    # Build a minimal curl (HTTPS only, no SSH/LDAP/RTMP/HTTP2/brotli/zstd)
    if(CMAKE_VERSION VERSION_GREATER_EQUAL "3.24")
        set(_curl_timestamp_opt DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
    else()
        set(_curl_timestamp_opt "")
    endif()
    ExternalProject_Add(curl_static
        # curl's mbedTLS backend only learned to build against mbedTLS 4.x in
        # 8.17.0 (#if MBEDTLS_VERSION_NUMBER >= 0x04000000: entropy/ctr_drbg out,
        # key parsing + RNG via PSA). 8.16.0 and older don't compile against 4.x.
        # 8.23.0 is a stable release well past that; it also covers the earlier
        # 8.8.0 psa_crypto_init() fix that TLS 1.3 needs. Verified end-to-end:
        # curl 8.23.0 + mbedTLS 4.2.0, live TLS 1.2 and TLS 1.3 handshakes OK.
        URL          https://curl.se/download/curl-8.23.0.tar.gz
        ${_curl_timestamp_opt}
        CONFIGURE_COMMAND
            <SOURCE_DIR>/configure
                --prefix=<INSTALL_DIR>
                --disable-shared
                --enable-static
                ${_curl_tls_flag}
                --disable-ldap
                --disable-ldaps
                --disable-rtsp
                --disable-dict
                --disable-telnet
                --disable-tftp
                --disable-pop3
                --disable-imap
                --disable-smtp
                --disable-gopher
                --disable-smb
                --disable-mqtt
                --disable-rtmp
                --without-librtmp
                --without-brotli
                --without-zstd
                --without-libssh
                --without-libssh2
                --without-nghttp2
                --without-libidn2
                --without-libpsl
                --without-gssapi
                --without-krb4
                --disable-versioned-symbols
                "CFLAGS=${_curl_cflags}"
                # Force curl to compile against OUR from-source mbedTLS, not a
                # system one. A system 2.x (common via Homebrew/MacPorts on macOS)
                # would make curl emit the old *_ret symbol names and 2.x struct
                # layouts, which then fail to link against (or silently mismatch)
                # our ${MBEDTLS_VERSION} libs. A command-line -I is searched before
                # any compiler default / CPATH, so our headers always win.
                "CPPFLAGS=-I${MBEDTLS_INSTALL_DIR}/include"
                "LDFLAGS=-L${MBEDTLS_INSTALL_DIR}/lib"
        BUILD_COMMAND   $(MAKE)
        INSTALL_COMMAND $(MAKE) install
        BUILD_IN_SOURCE 0
    )

    # curl must configure/link against the mbedTLS we just built, so
    # mbedtls_static has to finish (build + install) before curl starts.
    add_dependencies(curl_static mbedtls_static)

    ExternalProject_Get_Property(curl_static INSTALL_DIR)
    set(STATIC_CURL_INCLUDE "${INSTALL_DIR}/include")
    set(STATIC_CURL_LIB     "${INSTALL_DIR}/lib/libcurl.a")

    add_library(curl_static_lib STATIC IMPORTED GLOBAL)
    set_target_properties(curl_static_lib PROPERTIES
        IMPORTED_LOCATION "${STATIC_CURL_LIB}"
    )
    add_dependencies(curl_static_lib curl_static)

    if(NOT APPLE)
        add_link_options(-static-libgcc -static-libstdc++)
    endif()
endif()

# ── MinGW static: build a minimal Schannel curl from source (single-file exe) ──
# Windows' native TLS (Schannel) drops curl's whole optional-dependency tree
# (OpenSSL, brotli, zstd, idn2, psl, libssh2, nghttp2/3, ngtcp2), so the final
# binary needs none of those DLLs. HTTP_ONLY keeps just HTTP/HTTPS. This mirrors
# the MSVC Windows build, which also uses Schannel.
if(STATIC_BUILD AND MINGW)
    # project() only enabled CXX, so CMAKE_C_COMPILER is empty here — enable C so
    # the curl sub-build gets a valid compiler (curl is a C project).
    enable_language(C)
    include(ExternalProject)
    if(CMAKE_VERSION VERSION_GREATER_EQUAL "3.24")
        set(_curl_ts DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
    else()
        set(_curl_ts "")
    endif()
    set(_CURL_INSTALL "${CMAKE_BINARY_DIR}/curl_install")
    ExternalProject_Add(curl_static_mingw
        # Kept in lockstep with the *nix static curl above (8.23.0). This build
        # uses Schannel, not mbedTLS, so the mbedTLS-4.x/TLS issues don't apply
        # here, but staying on one curl version avoids drift.
        URL https://curl.se/download/curl-8.23.0.tar.gz
        ${_curl_ts}
        CMAKE_ARGS
            -DCMAKE_BUILD_TYPE=Release
            -DCMAKE_INSTALL_PREFIX=${_CURL_INSTALL}
            -DCMAKE_C_COMPILER=${CMAKE_C_COMPILER}
            -DCMAKE_RC_COMPILER=${CMAKE_RC_COMPILER}
            -DBUILD_SHARED_LIBS=OFF
            -DBUILD_CURL_EXE=OFF
            -DBUILD_TESTING=OFF
            -DHTTP_ONLY=ON
            -DCURL_USE_SCHANNEL=ON
            -DCURL_USE_OPENSSL=OFF
            -DCURL_USE_LIBSSH2=OFF
            -DCURL_USE_LIBPSL=OFF
            -DUSE_LIBIDN2=OFF
            -DCURL_BROTLI=OFF
            -DCURL_ZSTD=OFF
            -DUSE_NGHTTP2=OFF
            -DUSE_NGTCP2=OFF
            -DENABLE_UNIX_SOCKETS=OFF
        BUILD_BYPRODUCTS "${_CURL_INSTALL}/lib/libcurl.a"
    )
    set(STATIC_CURL_INCLUDE "${_CURL_INSTALL}/include")
    add_library(curl_static_lib STATIC IMPORTED GLOBAL)
    set_target_properties(curl_static_lib PROPERTIES
        IMPORTED_LOCATION "${_CURL_INSTALL}/lib/libcurl.a")
    add_dependencies(curl_static_lib curl_static_mingw)
    # Linking curl statically on Windows: consumers must define CURL_STATICLIB so
    # curl.h does not mark the API as __declspec(dllimport).
    add_compile_definitions(CURL_STATICLIB)

    # mbedTLS from source for the app's own crypto (curl itself uses Schannel, so
    # only libmbedcrypto is needed here). Built with the same MinGW toolchain so
    # it links cleanly into the single-file static exe.
    # 4.3.0 (PSA backend; security release — see the Linux/macOS note above). curl
    # here uses Schannel, so only the crypto lib is linked; 4.x still emits a
    # compat-named libmbedcrypto.a, so the byproduct path below is unchanged.
    set(MBEDTLS_VERSION "4.3.0" CACHE STRING "mbedTLS version (MinGW static)")
    set(_MBEDTLS_INSTALL "${CMAKE_BINARY_DIR}/mbedtls_install")
    ExternalProject_Add(mbedtls_static_mingw
        URL https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-${MBEDTLS_VERSION}/mbedtls-${MBEDTLS_VERSION}.tar.bz2
        ${_curl_ts}
        # TLS is Schannel here, but the parallel chunk downloader still calls PSA
        # md5 from 4 worker threads at once, so libmbedcrypto must be thread-safe:
        # enable the threading layer (pthread -> MinGW winpthreads). Without it the
        # concurrent PSA calls race on global state and crash intermittently.
        PATCH_COMMAND python3 <SOURCE_DIR>/tf-psa-crypto/scripts/config.py set MBEDTLS_THREADING_C
              COMMAND python3 <SOURCE_DIR>/tf-psa-crypto/scripts/config.py set MBEDTLS_THREADING_PTHREAD
        CMAKE_ARGS
            -DCMAKE_BUILD_TYPE=Release
            -DCMAKE_INSTALL_PREFIX=${_MBEDTLS_INSTALL}
            -DCMAKE_C_COMPILER=${CMAKE_C_COMPILER}
            -DENABLE_TESTING=OFF
            -DENABLE_PROGRAMS=OFF
            -DUSE_SHARED_MBEDTLS_LIBRARY=OFF
            -DUSE_STATIC_MBEDTLS_LIBRARY=ON
            -DMBEDTLS_FATAL_WARNINGS=OFF   # GCC 15 -Wunterminated-string-initialization vs mbedTLS -Werror
        BUILD_BYPRODUCTS "${_MBEDTLS_INSTALL}/lib/libmbedcrypto.a"
    )
    set(MBEDTLS_MINGW_INCLUDE "${_MBEDTLS_INSTALL}/include")
    set(MBEDTLS_LIB_CRYPTO_MINGW "${_MBEDTLS_INSTALL}/lib/libmbedcrypto.a")
endif()

# ── Hint: if you didn't pass -DCMAKE_TOOLCHAIN_FILE, try to auto-detect vcpkg ─
if(NOT DEFINED CMAKE_TOOLCHAIN_FILE AND DEFINED ENV{VCPKG_ROOT} AND NOT MINGW)
    set(CMAKE_TOOLCHAIN_FILE "$ENV{VCPKG_ROOT}/scripts/buildsystems/vcpkg.cmake"
        CACHE STRING "vcpkg toolchain")
    message(STATUS "Auto-detected vcpkg at $ENV{VCPKG_ROOT}")
endif()

# ── Dependencies via vcpkg (or system) ────────────────────────────────────────

# curl (skipped for MinGW static — we build our own minimal Schannel curl above)
if(NOT (STATIC_BUILD AND MINGW))
    find_package(CURL CONFIG QUIET)      # vcpkg installs a CONFIG-mode package
    if(NOT CURL_FOUND)
        find_package(CURL REQUIRED)      # system fallback (MODULE mode)
    endif()
endif()

# nlohmann/json
find_package(nlohmann_json CONFIG QUIET)
if(NOT nlohmann_json_FOUND)
    # Not installed — download single header at configure time
    set(JSON_DIR "${CMAKE_BINARY_DIR}/_json")
    set(JSON_HDR "${JSON_DIR}/nlohmann/json.hpp")
    if(NOT EXISTS "${JSON_HDR}")
        message(STATUS "Downloading nlohmann/json single header...")
        file(DOWNLOAD
            "https://github.com/nlohmann/json/releases/download/v3.11.3/json.hpp"
            "${JSON_HDR}"
            SHOW_PROGRESS
            STATUS DL_STATUS)
        list(GET DL_STATUS 0 DL_CODE)
        if(NOT DL_CODE EQUAL 0)
            message(FATAL_ERROR
                "Failed to download nlohmann/json. "
                "Install it via: vcpkg install nlohmann-json:x64-windows")
        endif()
    endif()
    add_library(nlohmann_json::nlohmann_json INTERFACE IMPORTED)
    target_include_directories(nlohmann_json::nlohmann_json INTERFACE "${JSON_DIR}")
endif()

# minizip (for cross-platform ZIP writing, used by IPA patching)
# Try CONFIG mode first (vcpkg), then pkg-config (Linux system), then manual find
find_package(minizip CONFIG QUIET)
# vcpkg minizip >= 1.3.2 (zlib's own CMake package) exports MINIZIP::minizip
# (shared) or MINIZIP::minizipstatic (static) instead of minizip::minizip.
if(minizip_FOUND AND NOT TARGET minizip::minizip)
    if(TARGET MINIZIP::minizip)
        add_library(minizip::minizip INTERFACE IMPORTED)
        target_link_libraries(minizip::minizip INTERFACE MINIZIP::minizip)
    elseif(TARGET MINIZIP::minizipstatic)
        add_library(minizip::minizip INTERFACE IMPORTED)
        target_link_libraries(minizip::minizip INTERFACE MINIZIP::minizipstatic)
    else()
        set(minizip_FOUND FALSE)
    endif()
endif()
if(NOT minizip_FOUND)
    find_package(unofficial-minizip CONFIG QUIET)
    if(unofficial-minizip_FOUND)
        add_library(minizip::minizip ALIAS unofficial::minizip::minizip)
        set(minizip_FOUND TRUE)
    endif()
endif()
if(NOT minizip_FOUND)
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
        # IMPORTED_TARGET makes pkg-config resolve full library paths into the
        # PkgConfig::MINIZIP target, so no -L search is needed. Plain
        # pkg_check_modules only yields the bare name (-lminizip) without a path,
        # which fails to link on Apple Silicon (Homebrew lives in
        # /opt/homebrew/lib, not searched by default): "ld: library 'minizip' not found".
        pkg_check_modules(MINIZIP QUIET IMPORTED_TARGET minizip)
        if(MINIZIP_FOUND)
            add_library(minizip::minizip INTERFACE IMPORTED)
            target_link_libraries(minizip::minizip INTERFACE PkgConfig::MINIZIP)
            set(minizip_FOUND TRUE)
        endif()
    endif()
endif()
if(NOT minizip_FOUND)
    # Manual fallback: look for zip.h / unzip.h directly
    find_path(MINIZIP_INCLUDE_DIR NAMES minizip/zip.h zip.h
              PATHS /usr/include /usr/local/include)
    find_library(MINIZIP_LIBRARY NAMES minizip
                 PATHS /usr/lib /usr/local/lib /usr/lib/x86_64-linux-gnu)
    if(MINIZIP_INCLUDE_DIR AND MINIZIP_LIBRARY)
        add_library(minizip::minizip INTERFACE IMPORTED)
        target_include_directories(minizip::minizip INTERFACE ${MINIZIP_INCLUDE_DIR})
        target_link_libraries(minizip::minizip INTERFACE ${MINIZIP_LIBRARY})
        set(minizip_FOUND TRUE)
        message(STATUS "minizip found manually: ${MINIZIP_LIBRARY}")
    endif()
endif()

# MINIZIP_ENABLED is the honest "ZIP patching is available" flag for the summary.
# (minizip_FOUND gets cleared in the non-Windows static blocks so the dynamic
# minizip::minizip target isn't linked on top of the static .a — that clear is a
# link-gating detail, not a statement that minizip is unavailable.)
if(minizip_FOUND)
    message(STATUS "minizip found — full ZIP patching enabled")
    add_compile_definitions(HAVE_MINIZIP)
    set(MINIZIP_ENABLED TRUE)
elseif(STATIC_BUILD AND APPLE)
    # Built from source further below (with HAVE_MINIZIP forced on the target),
    # so the "not found" warning would be misleading here.
    message(STATUS "minizip will be built from source (macOS static)")
    set(MINIZIP_ENABLED TRUE)
else()
    set(MINIZIP_ENABLED FALSE)
    if(WIN32)
        message(WARNING
            "minizip NOT found — IPA zip patching will use fallback (metadata may be missing).\n"
            "Install with: vcpkg install minizip:x64-windows")
    else()
        message(WARNING
            "minizip NOT found — IPA zip patching will use fallback (metadata may be missing).\n"
            "Install with: sudo apt install libminizip-dev   (Debian/Ubuntu)\n"
            "              brew install minizip              (macOS)")
    endif()
endif()


find_package(ZLIB QUIET)

# ── mbedTLS (app crypto: AES-256-GCM / SHA-256 / MD5 / PBKDF2 / RNG) ──────────
# Static *nix builds (Linux/macOS) compile mbedTLS from source at the top of this
# file; MinGW static builds it from source in the MinGW block above. Every other
# case (dynamic builds; MSVC static via vcpkg) discovers an installed mbedTLS here
# and links MbedTLS::mbedcrypto. (On Windows curl keeps using Schannel, so only
# mbedcrypto — the app-crypto part — is needed there; libssl/libmbedtls is not.)
set(_mbedtls_from_source FALSE)
if(STATIC_BUILD AND (NOT WIN32 OR MINGW))
    set(_mbedtls_from_source TRUE)
endif()
# MSVC static links the crypto .lib by explicit vcpkg path below, so it doesn't
# need the CMake target — only the dynamic / non-Windows-static builds do.
# MBED_CRYPTO_LIB holds the crypto target the final link will use; the name
# differs by major version (2.x/3.x: mbedcrypto; 4.x: tfpsacrypto, since crypto
# moved to the TF-PSA-Crypto project).
set(MBED_CRYPTO_LIB "")
if(NOT _mbedtls_from_source AND NOT (STATIC_BUILD AND WIN32))
    find_package(MbedTLS CONFIG QUIET)   # vcpkg / distros shipping MbedTLSConfig.cmake
    if(MbedTLS_FOUND)
        if(TARGET MbedTLS::mbedcrypto)
            set(MBED_CRYPTO_LIB MbedTLS::mbedcrypto)      # 2.x / 3.x (or 4.x compat alias)
        elseif(TARGET MbedTLS::tfpsacrypto)
            set(MBED_CRYPTO_LIB MbedTLS::tfpsacrypto)     # 4.x
        else()
            message(FATAL_ERROR "MbedTLS CMake package found but no crypto target "
                "(MbedTLS::mbedcrypto / MbedTLS::tfpsacrypto)")
        endif()
        message(STATUS "mbedTLS found via CMake config package (crypto: ${MBED_CRYPTO_LIB})")
    else()
        # Older distros (notably Debian/Ubuntu with mbedTLS 2.x) install the
        # library and headers but NO MbedTLSConfig.cmake, so find_package(CONFIG)
        # comes up empty even though mbedTLS is present. Locate the crypto lib
        # (3.x: libmbedcrypto; 4.x: libtfpsacrypto) and the headers by hand and
        # wrap them in a MbedTLS::mbedcrypto target. Only the crypto part is
        # needed: curl supplies its own TLS, and our app crypto lives entirely in
        # it — independent of mbedx509 / mbedtls.
        find_path(MBEDTLS_INCLUDE_DIR NAMES mbedtls/version.h)
        find_library(MBEDCRYPTO_LIBRARY NAMES mbedcrypto tfpsacrypto)
        if(NOT MBEDTLS_INCLUDE_DIR OR NOT MBEDCRYPTO_LIBRARY)
            message(FATAL_ERROR
                "mbedTLS not found. Install it:\n"
                "  Windows (vcpkg): vcpkg install mbedtls:x64-windows[-static]\n"
                "  macOS (brew):    brew install mbedtls\n"
                "  Debian/Ubuntu:   sudo apt install libmbedtls-dev\n"
                "(or point CMAKE_PREFIX_PATH at a custom install prefix)")
        endif()
        add_library(MbedTLS::mbedcrypto UNKNOWN IMPORTED)
        set_target_properties(MbedTLS::mbedcrypto PROPERTIES
            IMPORTED_LOCATION "${MBEDCRYPTO_LIBRARY}"
            INTERFACE_INCLUDE_DIRECTORIES "${MBEDTLS_INCLUDE_DIR}")
        set(MBED_CRYPTO_LIB MbedTLS::mbedcrypto)
        message(STATUS "mbedTLS found manually (no CMake config): ${MBEDCRYPTO_LIBRARY}")
    endif()
endif()


# Text formatting is provided by the dependency-free ipt::format() in
# compat_format.h — no std::format / {fmt} needed, so nothing to detect or link
# here. See that header for why (Apple availability-gating + <chrono> pulling in
# <format>).

# ── Unicorn Engine (for SAP signing: Apple dylib x86-64 emulation) ────────────
#
# Windows static:  vcpkg install unicorn:x64-windows-static
# Windows dynamic: vcpkg install unicorn:x64-windows
# Linux:           sudo apt install libunicorn-dev
# macOS:           brew install unicorn
#
# With the vcpkg toolchain active, find_library resolves the correct
# triplet's lib/ directory automatically — no explicit PATHS needed.

find_library(UNICORN_LIBRARY NAMES unicorn)
find_path(UNICORN_INCLUDE_DIR NAMES unicorn/unicorn.h)

# Fallback: scan common system paths if not found via vcpkg
if(NOT UNICORN_LIBRARY)
    find_library(UNICORN_LIBRARY NAMES unicorn
        PATHS /usr/lib /usr/local/lib /usr/lib/x86_64-linux-gnu
              /opt/homebrew/lib)
endif()
if(NOT UNICORN_INCLUDE_DIR)
    find_path(UNICORN_INCLUDE_DIR NAMES unicorn/unicorn.h
        PATHS /usr/include /usr/local/include /opt/homebrew/include)
endif()

# On macOS static build: always build unicorn from source to get .a
# A system .dylib from brew won't work for a fully static binary
if(STATIC_BUILD AND APPLE AND (NOT UNICORN_LIBRARY OR UNICORN_LIBRARY MATCHES "\.dylib$"))
    unset(UNICORN_LIBRARY CACHE)
    unset(UNICORN_INCLUDE_DIR CACHE)
    message(STATUS "macOS static build: will build unicorn.a from source")
endif()

# MinGW static: a found .dll.a would link dynamically — build the static .a from
# source instead (same GCC toolchain → fast TCG, no libunicorn.dll dependency).
if(STATIC_BUILD AND MINGW)
    unset(UNICORN_LIBRARY CACHE)
    unset(UNICORN_INCLUDE_DIR CACHE)
    message(STATUS "MinGW static build: will build libunicorn.a from source")
endif()

# MSVC: build unicorn from source too (x86-only), instead of the vcpkg package.
# vcpkg ships all ~16 QEMU targets (huge) and we only emulate x86; a from-source
# single-arch Release build is far smaller, removes the vcpkg dependency, and in
# practice runs FASTER than the vcpkg package (kbsync/SAP emulation measurably
# quicker — the lean /O2 x86 build + the asm setjmp/longjmp wrapper win out; the
# feared "no computed goto" MSVC-TCG penalty did not materialise).
if(MSVC)
    unset(UNICORN_LIBRARY CACHE)
    unset(UNICORN_INCLUDE_DIR CACHE)
    message(STATUS "MSVC: will build unicorn from source (x86 only) instead of vcpkg")
endif()

if(UNICORN_LIBRARY AND UNICORN_INCLUDE_DIR)
    message(STATUS "Unicorn Engine: ${UNICORN_LIBRARY}")
    message(STATUS "Unicorn headers: ${UNICORN_INCLUDE_DIR}")
elseif(APPLE)
    # On macOS: FetchContent breaks because Unicorn's nested project() loses
    # arch flags. Use ExternalProject_Add which runs cmake as a subprocess
    # with explicit CMAKE_ARGS — arch flags are properly forwarded.
    message(STATUS "System Unicorn not found — building static unicorn from source")
    include(ExternalProject)
    include(FetchContent)

    set(_UNICORN_INSTALL "${CMAKE_BINARY_DIR}/unicorn_install")

    ExternalProject_Add(unicorn_static_build
        GIT_REPOSITORY https://github.com/unicorn-engine/unicorn.git
        GIT_TAG        2.1.4
        GIT_SHALLOW    TRUE
        ${_curl_timestamp_opt}
        CMAKE_ARGS
            -DCMAKE_BUILD_TYPE=Release
            -DCMAKE_INSTALL_PREFIX=${_UNICORN_INSTALL}
            -DCMAKE_OSX_ARCHITECTURES=${CMAKE_OSX_ARCHITECTURES}
            -DCMAKE_OSX_DEPLOYMENT_TARGET=${CMAKE_OSX_DEPLOYMENT_TARGET}
            -DUNICORN_BUILD_SHARED=OFF
            -DUNICORN_BUILD_SAMPLES=OFF
            -DUNICORN_BUILD_TESTS=OFF
            -DUNICORN_ARCH=x86
            -DUNICORN_ARCH_X86=ON
            -DUNICORN_ARCH_ARM=OFF
            -DUNICORN_ARCH_ARM64=OFF
            -DUNICORN_ARCH_MIPS=OFF
            -DUNICORN_ARCH_SPARC=OFF
            -DUNICORN_ARCH_PPC=OFF
            -DUNICORN_ARCH_RISCV=OFF
            -DUNICORN_ARCH_S390X=OFF
            -DUNICORN_ARCH_TRICORE=OFF
        BUILD_BYPRODUCTS "${_UNICORN_INSTALL}/lib/libunicorn.a"
    )

    set(UNICORN_LIBRARY    "${_UNICORN_INSTALL}/lib/libunicorn.a")
    set(UNICORN_INCLUDE_DIR "${_UNICORN_INSTALL}/include")
    set(UNICORN_NEEDS_EXTERNAL_BUILD TRUE)  # add_dependencies handled after add_executable

    # Patch at BUILD time (after unicorn install):
    # 1. Remove crc32c.c.o (which exports conflicting crc32 + needed crc32c)
    # 2. Add a stub that provides crc32c without crc32 (zlib covers crc32)
    set(_UNICORN_PATCH_SCRIPT "${CMAKE_BINARY_DIR}/patch_unicorn.sh")
    file(WRITE "${_UNICORN_PATCH_SCRIPT}" "#!/bin/sh
set -e
UNICORN_A=\"${_UNICORN_INSTALL}/lib/libunicorn.a\"
STUB_C=\"${CMAKE_BINARY_DIR}/crc32c_stub.c\"
STUB_O=\"${CMAKE_BINARY_DIR}/crc32c_stub.o\"

# crc32c stub: software implementation of CRC32C (Castagnoli polynomial)
# Provides the symbol that helper.c.o needs without conflicting with zlib
cat > \"\${STUB_C}\" << 'EOF'
#include <stdint.h>
#include <stddef.h>
uint32_t crc32c(uint32_t crc, const uint8_t *buf, size_t len) {
    crc = ~crc;
    for (size_t i = 0; i < len; i++) {
        crc ^= buf[i];
        for (int j = 0; j < 8; j++)
            crc = (crc >> 1) ^ ((uint32_t)0x82F63B78u & -((int)(crc & 1)));
    }
    return ~crc;
}
EOF

# Remove the conflicting object (exports duplicate crc32 + crc32c)
ar d \"\${UNICORN_A}\" crc32c.c.o || true

# Compile and add our crc32c stub
cc -O2 -arch ${CMAKE_OSX_ARCHITECTURES} -mmacosx-version-min=${CMAKE_OSX_DEPLOYMENT_TARGET} -c \"\${STUB_C}\" -o \"\${STUB_O}\"
ar r \"\${UNICORN_A}\" \"\${STUB_O}\"
ranlib \"\${UNICORN_A}\"
echo \"unicorn patched: crc32c.c.o removed, crc32c stub added\"
")
    execute_process(COMMAND chmod +x "${_UNICORN_PATCH_SCRIPT}")

    ExternalProject_Add_Step(unicorn_static_build patch_crc32
        COMMAND sh "${_UNICORN_PATCH_SCRIPT}"
        DEPENDEES install
        COMMENT "Patching libunicorn.a: replacing crc32c.c.o with clean stub"
    )
    message(STATUS "Unicorn will be built as static lib: ${UNICORN_LIBRARY}")
elseif(NOT WIN32 OR MINGW OR MSVC)
    # Linux / MinGW-w64: build from source with the same GCC toolchain (fast TCG).
    # MSVC: also built from source here (x86-only, self-contained, no vcpkg) — far
    # smaller than the vcpkg package and, in practice, faster (see the MSVC note
    # above). The MinGW os-win32.h setjmp patch below is a no-op under MSVC (its
    # branch isn't the one MSVC compiles); the from-source unicorn also has no
    # zlib-crc32 clash, so the MSVC link needs no /FORCE:MULTIPLE.
    message(STATUS "System Unicorn not found — building from source (x86 only, ~30s)")
    include(FetchContent)
    FetchContent_Declare(
        unicorn_src
        GIT_REPOSITORY https://github.com/unicorn-engine/unicorn.git
        GIT_TAG        2.1.4
        GIT_SHALLOW    TRUE
    )
    set(UNICORN_BUILD_SHARED OFF CACHE BOOL "" FORCE)
    set(UNICORN_BUILD_SAMPLES OFF CACHE BOOL "" FORCE)  # skip sample_x86, shellcode, …
    set(UNICORN_BUILD_TESTS   OFF CACHE BOOL "" FORCE)
    # unicorn 2.1.x selects targets via the UNICORN_ARCH *string* list, not the
    # per-arch UNICORN_ARCH_<NAME> booleans (those are ignored → all 16 QEMU
    # targets get built, which is huge and slow). We only emulate x86-64.
    set(UNICORN_ARCH "x86" CACHE STRING "" FORCE)
    FetchContent_MakeAvailable(unicorn_src)

    # ── Windows CFG fix: MinGW setjmp/longjmp via GCC builtins ────────────────
    # Without this, the MinGW build crashes silently at the first SAP/kbsync
    # emulation on any machine that has Windows "Exploit protection" Control Flow
    # Guard (CFG) enabled. QEMU/Unicorn drives the JIT with sigsetjmp in cpu_exec
    # and returns from a translated block via longjmp (cpu_loop_exit). On Win64
    # the CRT longjmp does SEH stack unwinding AND, under Exploit Protection,
    # validates the longjmp target (CFG longjmp hardening). Unwinding out of
    # JIT-generated code (which carries no unwind data) plus the target check both
    # trigger __fastfail — a silent process kill with no crash dump and no SEH/VEH
    # handler ever firing (exactly the symptom reported).
    #
    # Unicorn's os-win32.h already special-cases this for MSVC, using a custom asm
    # _setjmp_wrapper that yields a clean jmp_buf — which is why the MSVC/vcpkg
    # build survives the same protection. Its MinGW branch, however, used
    # _setjmp(env, NULL), which still goes through the CRT longjmp and dies under
    # CFG. We rewrite that branch to use GCC's __builtin_setjmp/__builtin_longjmp:
    # a plain register-restore jump with no SEH unwinding and no CRT longjmp
    # hardening, bypassing both mechanisms. jmp_buf is larger than the 5 slots the
    # builtin needs; __builtin_longjmp only yields value 1, which cpu_exec treats
    # as "returned via longjmp" (it checks != 0), so the control flow is preserved.
    #
    # Patched on disk at configure time (so it survives a fresh FetchContent
    # clone); idempotent; os-win32.h is a header, so Ninja rebuilds every TU that
    # includes it. Only affects the MinGW-from-source build — MSVC/system Unicorn
    # is untouched.
    set(_OSW_FILE "${unicorn_src_SOURCE_DIR}/qemu/include/sysemu/os-win32.h")
    if(EXISTS "${_OSW_FILE}")
        file(READ "${_OSW_FILE}" _OSW_SRC)
        string(FIND "${_OSW_SRC}" "ipatool: MinGW builtin setjmp" _OSW_DONE)
        if(_OSW_DONE EQUAL -1)
            string(REPLACE
                "#else // MingW\n\n#undef setjmp\n#define setjmp(env) _setjmp(env, NULL)\n#endif"
                "#else // MinGW -- ipatool: MinGW builtin setjmp (Windows CFG fix)\n/* GCC builtins: a plain register-restore jump with NO SEH stack unwinding and\n * NO CRT longjmp hardening. On Win64 the CRT longjmp unwinds the stack and,\n * under Windows Exploit Protection, validates the longjmp target (CFG longjmp\n * hardening); both __fastfail when returning out of JIT-generated code via\n * cpu_loop_exit. The builtins bypass the CRT entirely. */\n#undef setjmp\n#define setjmp(env) __builtin_setjmp(env)\n#undef longjmp\n#define longjmp(env, val) __builtin_longjmp((env), 1)\n#endif"
                _OSW_SRC "${_OSW_SRC}")
            file(WRITE "${_OSW_FILE}" "${_OSW_SRC}")
            message(STATUS "Unicorn os-win32.h patched — MinGW setjmp/longjmp via GCC builtins (Windows CFG fix)")
        else()
            message(STATUS "Unicorn os-win32.h already patched (MinGW builtin setjmp/longjmp)")
        endif()
    else()
        message(WARNING "os-win32.h not found at ${_OSW_FILE} — Windows CFG setjmp fix NOT applied")
    endif()

    set(UNICORN_LIBRARY unicorn)
    set(UNICORN_INCLUDE_DIR ${unicorn_src_SOURCE_DIR}/include)
    message(STATUS "Unicorn built from source: ${UNICORN_INCLUDE_DIR}")
else()
    message(FATAL_ERROR
        "Unicorn Engine NOT found.\n"
        "  Windows: vcpkg install unicorn:x64-windows-static  (static build)\n"
        "           vcpkg install unicorn:x64-windows          (dynamic build)\n"
        "  Or pass: -DUNICORN_LIBRARY=<path/to/unicorn.lib> -DUNICORN_INCLUDE_DIR=<path>\n"
    )
endif()



# ── Target ────────────────────────────────────────────────────────────────────

# ── Windows version resource + application manifest ───────────────────────────
# Single source of truth for the version is project(... VERSION ...) at the top.
# version.rc and app.manifest are generated from *.in templates, so the four-part
# Windows version (1.3.7 -> 1.3.7.0) is derived automatically — nothing here is
# hand-edited per build. To release a new version, bump it once in project().
if(WIN32)
    set(IPATOOL_VERSION_MAJOR ${PROJECT_VERSION_MAJOR})
    set(IPATOOL_VERSION_MINOR ${PROJECT_VERSION_MINOR})
    set(IPATOOL_VERSION_PATCH ${PROJECT_VERSION_PATCH})
    if(PROJECT_VERSION_TWEAK)
        set(IPATOOL_VERSION_TWEAK ${PROJECT_VERSION_TWEAK})
    else()
        set(IPATOOL_VERSION_TWEAK 0)   # Windows wants 4 parts
    endif()
    set(IPATOOL_VERSION_STR
        "${IPATOOL_VERSION_MAJOR}.${IPATOOL_VERSION_MINOR}.${IPATOOL_VERSION_PATCH}.${IPATOOL_VERSION_TWEAK}")

    set(IPATOOL_COMPANY           "Vladimir")
    set(IPATOOL_PRODUCT           "Ipatool.cpp")
    set(IPATOOL_DESCRIPTION       "Ipatool.cpp")
    set(IPATOOL_INTERNAL_NAME     "ipatool")
    set(IPATOOL_ORIGINAL_FILENAME "ipatool.exe")
    set(IPATOOL_COPYRIGHT         "Copyright (C) 2026 Vladimir")

    # Manifest first — version.rc references the generated file by absolute path.
    configure_file(${CMAKE_CURRENT_SOURCE_DIR}/app.manifest.in
                   ${CMAKE_CURRENT_BINARY_DIR}/app.manifest @ONLY)
    set(IPATOOL_MANIFEST_PATH ${CMAKE_CURRENT_BINARY_DIR}/app.manifest)
    configure_file(${CMAKE_CURRENT_SOURCE_DIR}/version.rc.in
                   ${CMAKE_CURRENT_BINARY_DIR}/version.rc @ONLY)
endif()

add_executable(ipatool
    main.cpp
    protect.cpp
    hwid.cpp
    device_mac.cpp
    appstore.cpp
    http_client.cpp
    system_proxy.cpp
    plist.cpp
    sha2.cpp
    aes.cpp
    # SAP signing (v2.4.0+): Unicorn-based Apple dylib emulator
    MachImage.cpp
    ShimRuntime.cpp
    SapSigner.cpp
    CryptoEngine.cpp
    # Windows resources (binary assets embedded in EXE)
    $<$<PLATFORM_ID:Windows>:binary_resources.rc>
    # Windows version info + application manifest (generated from *.in templates)
    $<$<PLATFORM_ID:Windows>:${CMAKE_CURRENT_BINARY_DIR}/version.rc>
    # Headers
    appstore.h
    device_mac.h
    ipatool.h
    protect.h
    http_client.h
    hwid.h
    plist.h
    sha2.h
    aes.h
    MachImage.h
    ShimRuntime.h
    SapSigner.h
    CryptoEngine.h
    # Misc / support headers
    compat_format.h
    path_utf8.h
    binary_resources.h
    binary_embedded_assets.h
)

target_include_directories(ipatool PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${UNICORN_INCLUDE_DIR}
)

if(UNICORN_NEEDS_EXTERNAL_BUILD)
    add_dependencies(ipatool unicorn_static_build)
endif()

# ── Binary asset embedding ───────────────────────────────────────────────────────
# Linux:   objcopy --input binary → ELF .o with _binary_<name>_start symbols
# macOS:   CMake-generated .S assembly with .incbin → Mach-O .o (same symbols)
# Windows: .rc RCDATA (already handled above)
# Fallback (any platform): load from binary_assets/ directory at runtime

set(_BINARY_ASSETS CoreFP "CoreFP.icxs" CoreADI AppleMediaServices)

if(NOT WIN32)
    if(APPLE)
        # ── macOS: generate .S files with .incbin ────────────────────────────
        # Apple ld64 requires Mach-O objects — objcopy ELF output won't link.
        # Clang/Apple assembler supports .incbin natively.
        # Mach-O symbol convention: C `_binary_X_start` → asm `__binary_X_start`
        # (compiler adds one underscore, so we write two in asm).
        enable_language(ASM)   # needed to compile .S assembly files
        set(_BINARY_OBJS "")
        foreach(_ASSET ${_BINARY_ASSETS})
            string(REGEX REPLACE "[^A-Za-z0-9_]" "_" _SYM ${_ASSET})
            set(_ASM "${CMAKE_BINARY_DIR}/binary_asset_${_SYM}.S")
            set(_SRC "${CMAKE_CURRENT_SOURCE_DIR}/binary_assets/${_ASSET}")

            # Write the assembly file at configure time using configure_file trick
            # to handle the path properly (avoids CMake quoting issues with .incbin)
            set(_ASM_CONTENT ".section __DATA,__binary_assets
.global __binary_${_SYM}_start
__binary_${_SYM}_start:
    .incbin \"${_SRC}\"
__binary_${_SYM}_end:
.global __binary_${_SYM}_end
")
            file(WRITE "${_ASM}" "${_ASM_CONTENT}")
            list(APPEND _BINARY_OBJS ${_ASM})
        endforeach()

        target_sources(ipatool PRIVATE ${_BINARY_OBJS})
        target_compile_definitions(ipatool PRIVATE BINARY_ASSETS_EMBEDDED=1)
        message(STATUS "Binary assets: embedding via .incbin assembly (macOS)")

    else()
        # ── Linux: objcopy --input binary ────────────────────────────────────
        find_program(OBJCOPY_CMD NAMES objcopy
                     DOC "objcopy for embedding Apple binary assets")

        if(OBJCOPY_CMD)
            if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|amd64|AMD64")
                set(_OC_FMT  "elf64-x86-64")
                set(_OC_ARCH "i386:x86-64")
            elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64|ARM64")
                set(_OC_FMT  "elf64-aarch64")
                set(_OC_ARCH "aarch64")
            else()
                set(_OC_FMT  "elf64-x86-64")
                set(_OC_ARCH "i386:x86-64")
            endif()

            set(_BINARY_OBJS "")
            foreach(_ASSET ${_BINARY_ASSETS})
                string(REGEX REPLACE "[^A-Za-z0-9_]" "_" _SYM ${_ASSET})
                set(_OBJ "${CMAKE_BINARY_DIR}/binary_asset_${_SYM}.o")
                set(_SRC "${CMAKE_CURRENT_SOURCE_DIR}/binary_assets/${_ASSET}")

                add_custom_command(
                    OUTPUT  ${_OBJ}
                    COMMAND ${OBJCOPY_CMD}
                            --input-target  binary
                            --output-target ${_OC_FMT}
                            --binary-architecture ${_OC_ARCH}
                            ${_ASSET}
                            ${_OBJ}
                    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/binary_assets"
                    DEPENDS ${_SRC}
                    COMMENT "Embedding binary asset: ${_ASSET}"
                    VERBATIM
                )
                list(APPEND _BINARY_OBJS ${_OBJ})
            endforeach()

            target_sources(ipatool PRIVATE ${_BINARY_OBJS})
            target_compile_definitions(ipatool PRIVATE BINARY_ASSETS_EMBEDDED=1)
            message(STATUS "Binary assets: embedding via objcopy (Linux)")
        else()
            message(STATUS "Binary assets: objcopy not found — will load from binary_assets/ at runtime")
        endif()
    endif()
endif()

if(STATIC_BUILD AND NOT WIN32 AND NOT APPLE)
    # mbedTLS is built from source at the top of this file; link its static .a
    # directly (curl was configured --with-mbedtls, so libcurl.a references its
    # symbols, and the app crypto uses libmbedcrypto). zlib/minizip by full path.
    find_library(ZLIB_STATIC           NAMES libz.a      PATHS /usr/lib/x86_64-linux-gnu REQUIRED NO_DEFAULT_PATH)
    find_library(MINIZIP_STATIC        NAMES libminizip.a
                 PATHS /usr/lib/x86_64-linux-gnu /usr/lib/gcc/x86_64-linux-gnu/11
                       /usr/lib/gcc/x86_64-linux-gnu/12 /usr/lib/gcc/x86_64-linux-gnu/13)

    message(STATUS "Static mbedTLS:        ${MBEDTLS_INSTALL_DIR}")
    message(STATUS "Static zlib:           ${ZLIB_STATIC}")
    message(STATUS "Static minizip:        ${MINIZIP_STATIC}")

    add_dependencies(ipatool mbedtls_static)
    target_include_directories(ipatool PRIVATE "${MBEDTLS_INSTALL_DIR}/include")

    set(STATIC_LINK_LIBS
        curl_static_lib
        nlohmann_json::nlohmann_json
        ${MBEDTLS_LIB_TLS}
        ${MBEDTLS_LIB_X509}
        ${MBEDTLS_LIB_CRYPTO}
        ${UNICORN_LIBRARY}
        dl pthread
    )
    if(MINIZIP_STATIC)
        list(APPEND STATIC_LINK_LIBS ${MINIZIP_STATIC})
        set(minizip_FOUND FALSE)  # don't also link the dynamic minizip::minizip target below
    endif()
    list(APPEND STATIC_LINK_LIBS ${ZLIB_STATIC})
endif()

if(STATIC_BUILD AND APPLE AND NOT UNICORN_NEEDS_EXTERNAL_BUILD)
    # ── crc32 conflict fix (macOS, system/brew .a only) ──────────────────────
    # When unicorn comes from ExternalProject, patching is done at BUILD time
    # via ExternalProject_Add_Step — skip this configure-time block.
    if(UNICORN_LIBRARY MATCHES "\.a$")
        find_program(AR_CMD ar REQUIRED)
        set(_UNICORN_PATCHED "${CMAKE_BINARY_DIR}/libunicorn_nocrc32.a")
        file(REMOVE "${_UNICORN_PATCHED}")
        message(STATUS "Patching system unicorn: removing bundled crc32c.c.o...")
        execute_process(COMMAND cp -f "${UNICORN_LIBRARY}" "${_UNICORN_PATCHED}"
                        RESULT_VARIABLE _CP_RES)
        if(_CP_RES EQUAL 0)
            execute_process(COMMAND chmod u+w "${_UNICORN_PATCHED}")
            execute_process(COMMAND ${AR_CMD} d "${_UNICORN_PATCHED}" crc32c.c.o
                            RESULT_VARIABLE _AR_RES)
            if(_AR_RES EQUAL 0)
                message(STATUS "libunicorn_nocrc32.a created OK")
                set(UNICORN_LIBRARY "${_UNICORN_PATCHED}")
            else()
                message(WARNING "ar d failed — using original .a")
            endif()
        else()
            message(WARNING "cp failed — using original .a")
        endif()
    endif() # if(UNICORN_LIBRARY MATCHES .a)
endif() # if(STATIC_BUILD AND APPLE AND NOT UNICORN_NEEDS_EXTERNAL_BUILD)

if(STATIC_BUILD AND APPLE)
    # mbedTLS was built from source at the top of this file. Its static libs are
    # produced at BUILD time, so we can't find_library() them now (they don't
    # exist yet at configure time) — reference the install paths directly and
    # make ipatool depend on mbedtls_static so it's compiled/installed first.
    # Its headers also come from there. zlib is left dynamic — it's a system
    # library on every Mac (/usr/lib/libz.1.dylib), not a Homebrew dependency.
    add_dependencies(ipatool mbedtls_static)
    target_include_directories(ipatool PRIVATE "${MBEDTLS_INSTALL_DIR}/include")

    # minizip was also built from source (see top of file); reference its install
    # paths directly and depend on the target. HAVE_MINIZIP is normally set at
    # configure time from a found system/brew minizip — force it on here since we
    # supply our own and no brew minizip need be installed. (add_compile_definitions
    # wouldn't reach the already-created ipatool target, so use the target form.)
    set(MINIZIP_STATIC "${MZIP_INSTALL_DIR}/lib/libminizip.a")
    add_dependencies(ipatool minizip_static)
    target_include_directories(ipatool PRIVATE "${MZIP_INSTALL_DIR}/include")
    target_compile_definitions(ipatool PRIVATE HAVE_MINIZIP)

    message(STATUS "Static mbedTLS:        ${MBEDTLS_INSTALL_DIR}")
    message(STATUS "Static minizip:        ${MINIZIP_STATIC}")

    set(STATIC_LINK_LIBS
        curl_static_lib
        nlohmann_json::nlohmann_json
        ${MBEDTLS_LIB_TLS}
        ${MBEDTLS_LIB_X509}
        ${MBEDTLS_LIB_CRYPTO}
        z
        "-framework IOKit"
        "-framework CoreFoundation"
        "-framework SystemConfiguration"
        "-framework CoreServices"
    )
    if(MINIZIP_STATIC)
        list(APPEND STATIC_LINK_LIBS ${MINIZIP_STATIC})
        set(minizip_FOUND FALSE)  # don't also link the dynamic minizip::minizip target below
    endif()
endif()

if(STATIC_BUILD AND MINGW)
    # ── MinGW single-file static ────────────────────────────────────────────────
    # Our minimal Schannel curl + static libmbedcrypto/unicorn/minizip; no third-party
    # DLLs. minizip.a needs zlib+bzip2 → --start-group resolves archive ordering.
    target_link_libraries(ipatool PRIVATE
        curl_static_lib
        nlohmann_json::nlohmann_json
        ${UNICORN_LIBRARY}
        ${MBEDTLS_LIB_CRYPTO_MINGW}
        -Wl,--start-group -lminizip -lz -lbz2 -Wl,--end-group
        # Schannel + Windows system deps
        ws2_32 crypt32 bcrypt secur32 wldap32 normaliz iphlpapi shell32 winhttp)
    target_include_directories(ipatool PRIVATE "${STATIC_CURL_INCLUDE}" "${MBEDTLS_MINGW_INCLUDE}")
    add_dependencies(ipatool curl_static_mingw mbedtls_static_mingw)
    # -static → pull libgcc/libstdc++/libwinpthread in too; unicorn bundles its
    # own zlib (crc32c.c) → allow the duplicate.
    target_link_options(ipatool PRIVATE
        -static -static-libgcc -static-libstdc++ -Wl,--allow-multiple-definition)
elseif(STATIC_BUILD AND NOT WIN32 AND NOT APPLE)
    # Linux static: use full .a paths built above
    target_link_libraries(ipatool PRIVATE ${STATIC_LINK_LIBS})
    add_dependencies(ipatool curl_static)
    target_include_directories(ipatool PRIVATE "${STATIC_CURL_INCLUDE}")
    # unicorn bundles its own zlib (crc32c.c) — same conflict as on Windows
    # --allow-multiple-definition = Linux equivalent of /FORCE:MULTIPLE
    target_link_options(ipatool PRIVATE -Wl,--allow-multiple-definition)
elseif(STATIC_BUILD AND APPLE)
    # ── crc32 conflict fix (macOS) ───────────────────────────────────────────
    # unicorn bundles its own zlib (crc32c.c.o). macOS ld64 has no
    # --allow-multiple-definition. Fix: strip the duplicate from a copy of
    # the unicorn archive using 'ar d' at configure time.
    if(UNICORN_NEEDS_EXTERNAL_BUILD)
        # ExternalProject: unicorn .a is patched at BUILD time via Add_Step
        # Just link the final path — it will exist by link time
        list(APPEND STATIC_LINK_LIBS "${UNICORN_LIBRARY}")
        message(STATUS "Unicorn: will link ExternalProject static lib (patched at build time)")
    elseif(UNICORN_LIBRARY MATCHES "\.a$")
        # System/brew .a: patch at configure time
        message(STATUS "Unicorn is static .a — patching crc32 at configure time...")
        find_program(AR_CMD ar REQUIRED)
        set(_UNICORN_PATCHED "${CMAKE_BINARY_DIR}/libunicorn_nocrc32.a")
        file(REMOVE "${_UNICORN_PATCHED}")
        execute_process(COMMAND cp -f "${UNICORN_LIBRARY}" "${_UNICORN_PATCHED}")
        execute_process(COMMAND chmod u+w "${_UNICORN_PATCHED}")
        execute_process(COMMAND ${AR_CMD} d "${_UNICORN_PATCHED}" crc32c.c.o
                        RESULT_VARIABLE _AR_RES)
        if(_AR_RES EQUAL 0)
            message(STATUS "libunicorn_nocrc32.a OK")
            list(APPEND STATIC_LINK_LIBS "${_UNICORN_PATCHED}")
        else()
            message(WARNING "ar d failed — linking original .a")
            list(APPEND STATIC_LINK_LIBS "${UNICORN_LIBRARY}")
        endif()
    else()
        # .dylib — no crc32 conflict
        message(STATUS "Unicorn is .dylib — no crc32 patch needed")
        list(APPEND STATIC_LINK_LIBS "${UNICORN_LIBRARY}")
    endif()
    # macOS static: same idea as Linux — full .a paths, our own minimal curl
    message(STATUS "STATIC_LINK_LIBS: ${STATIC_LINK_LIBS}")
    target_link_libraries(ipatool PRIVATE ${STATIC_LINK_LIBS})
    add_dependencies(ipatool curl_static)
    target_include_directories(ipatool PRIVATE "${STATIC_CURL_INCLUDE}")
else()
    target_link_libraries(ipatool
        PRIVATE
            CURL::libcurl
            nlohmann_json::nlohmann_json
            ${UNICORN_LIBRARY}
    )
    if(NOT (STATIC_BUILD AND WIN32))
        # Dynamic build or non-Windows: link mbedTLS (app crypto). curl brings its
        # own TLS backend; only the crypto part is needed for our AES/SHA/MD5/
        # PBKDF2. MBED_CRYPTO_LIB is mbedcrypto on 2.x/3.x, tfpsacrypto on 4.x.
        target_link_libraries(ipatool PRIVATE ${MBED_CRYPTO_LIB})
    endif()
endif()
if(minizip_FOUND AND NOT MINGW)
    # MinGW links minizip (+z +bz2) itself in a --start-group above.
    target_link_libraries(ipatool PRIVATE minizip::minizip)
endif()

# ── Platform-specific ─────────────────────────────────────────────────────────

if(WIN32)
  if(MSVC)
    # iphlpapi  = GetAdaptersInfo (MAC address)
    # ws2_32    = Winsock (used by curl internally too)
    target_link_libraries(ipatool PRIVATE iphlpapi ws2_32 crypt32 wldap32 normaliz shell32 winhttp)

    # ── Release build: strip debug info from EXE, keep PDB separate ─────────────
    # /DEBUG:NONE  — no debug directory embedded in EXE (no PDB reference)
    # /OPT:REF     — remove unreferenced functions/data (smaller binary)
    # /OPT:ICF     — identical COMDAT folding (smaller binary)
    target_compile_options(ipatool PRIVATE
        $<$<CONFIG:Release>:/O2 /Ob2 /GL /DNDEBUG>
        $<$<CONFIG:RelWithDebInfo>:/O2 /Zi>
    )
    target_link_options(ipatool PRIVATE
        $<$<CONFIG:Release>:/DEBUG:NONE /OPT:REF /OPT:ICF /LTCG>
    )

    # ── unicorn link (MSVC) ───────────────────────────────────────────────────
    # UNICORN_LIBRARY is the from-source `unicorn` target (built above). Unlike the
    # old vcpkg package, this single-arch build does NOT bundle zlib's crc32 (only
    # QEMU's util/crc32c.c, which exports crc32c), so there is no clash with
    # zs.lib's crc32 — the link is clean, and /FORCE:MULTIPLE / LNK4088 are gone.
    target_link_libraries(ipatool PRIVATE "${UNICORN_LIBRARY}")
    target_link_options(ipatool PRIVATE
        /NODEFAULTLIB:LIBCMTD  # exclude debug CRT from Release build
        # We embed our own manifest via version.rc (resource id 1 RT_MANIFEST).
        # Stop the linker generating+embedding its default one, which would
        # otherwise clash with ours ("manifest resource already defined").
        /MANIFEST:NO
    )

    # Suppress MSVC warnings about "unsafe" CRT functions
    target_compile_definitions(ipatool PRIVATE
        _CRT_SECURE_NO_WARNINGS
        _WINSOCK_DEPRECATED_NO_WARNINGS
        NOMINMAX
        WIN32_LEAN_AND_MEAN
    )

    # MSVC warning flags
    target_compile_options(ipatool PRIVATE /W3 /wd4996)

    if(STATIC_BUILD)
        message(STATUS "Windows static build: using x64-windows-static triplet")
        # Derive vcpkg root from the toolchain file path:
        #   <vcpkg_root>/scripts/buildsystems/vcpkg.cmake  →  go up 3 levels
        get_filename_component(_TC "${CMAKE_TOOLCHAIN_FILE}" REALPATH)
        get_filename_component(_TC "${_TC}" DIRECTORY)   # buildsystems
        get_filename_component(_TC "${_TC}" DIRECTORY)   # scripts
        get_filename_component(_VCPKG_ROOT "${_TC}" DIRECTORY)  # vcpkg root
        set(_SSL_STATIC_DIR "${_VCPKG_ROOT}/installed/x64-windows-static")
        message(STATUS "Static mbedTLS dir: ${_SSL_STATIC_DIR}")
        # 4.x renamed the crypto lib mbedcrypto → tfpsacrypto; 2.x/3.x ship
        # mbedcrypto.lib. Pick whichever vcpkg installed.
        if(EXISTS "${_SSL_STATIC_DIR}/lib/tfpsacrypto.lib")
            set(_MBED_CRYPTO_LIB "${_SSL_STATIC_DIR}/lib/tfpsacrypto.lib")  # mbedTLS 4.x
        elseif(EXISTS "${_SSL_STATIC_DIR}/lib/mbedcrypto.lib")
            set(_MBED_CRYPTO_LIB "${_SSL_STATIC_DIR}/lib/mbedcrypto.lib")   # mbedTLS 2.x/3.x
        else()
            message(FATAL_ERROR
                "Neither tfpsacrypto.lib (4.x) nor mbedcrypto.lib (2.x/3.x) found at "
                "${_SSL_STATIC_DIR}/lib/\n"
                "Run: vcpkg install mbedtls:x64-windows-static")
        endif()
        target_include_directories(ipatool PRIVATE "${_SSL_STATIC_DIR}/include")
        # curl uses Schannel on Windows, so only the crypto lib (the app-crypto
        # part) is linked here — no libssl/mbedtls/mbedx509 needed.
        target_link_libraries(ipatool PRIVATE "${_MBED_CRYPTO_LIB}")
    endif()
  else()
    # ── MinGW-w64 (GCC) ─────────────────────────────────────────────────────────
    target_compile_options(ipatool PRIVATE -O2 -Wall -Wextra -Wno-unused-parameter)
    target_compile_definitions(ipatool PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
    target_link_options(ipatool PRIVATE -Wl,--allow-multiple-definition)
    if(NOT STATIC_BUILD)
        # Dynamic MinGW: the generic block already linked curl/mbedtls/unicorn;
        # add the Windows system deps + minizip here. (Static is fully handled by
        # the MinGW single-file branch above.)
        target_link_libraries(ipatool PRIVATE
            iphlpapi ws2_32 crypt32 bcrypt secur32 wldap32 normaliz shell32 winhttp
            -Wl,--start-group -lminizip -lz -lbz2 -Wl,--end-group)
        target_link_options(ipatool PRIVATE -static-libgcc -static-libstdc++)
    endif()
  endif()
else()
    target_compile_options(ipatool PRIVATE -Wall -Wextra -Wno-unused-parameter)
    if(APPLE AND NOT STATIC_BUILD)
        # IOKit needed for hwid.h (IOPlatformSerialNumber, IOPlatformUUID)
        # The rest are transitive dependencies of a dynamically-linked libcurl:
        #   SystemConfiguration — SCDynamicStoreCopyProxies (system proxy detection)
        #   CoreServices        — pulled in alongside SystemConfiguration on macOS
        #   z                   — zlib, used by curl's gzip/deflate Content-Encoding support
        # All of these are system libraries/frameworks present on every Mac —
        # not Homebrew dependencies, so static-linking them isn't possible or
        # necessary; linking against them dynamically doesn't affect portability.
        # (When STATIC_BUILD is on, all five are already added via
        # STATIC_LINK_LIBS above, IOKit included — adding them again here
        # would just produce harmless "duplicate libraries" linker warnings.)
        target_link_libraries(ipatool PRIVATE
            "-framework IOKit"
            "-framework CoreFoundation"
            "-framework SystemConfiguration"
            "-framework CoreServices"
            z
        )
    elseif(NOT APPLE AND NOT STATIC_BUILD)
        # Linux dynamic: system-proxy detection dlopen()s libproxy.so.1 at
        # runtime. dlopen needs libdl on glibc < 2.34 (it was merged into libc
        # after that; CMAKE_DL_LIBS is then empty, so this stays harmless).
        # Static Linux already links dl via STATIC_LINK_LIBS above.
        target_link_libraries(ipatool PRIVATE ${CMAKE_DL_LIBS})
    endif()
endif()

# ── zlib for the app itself (raw inflate of the range-read Info.plist) ──────────
# get_version_metadata now decompresses one ZIP entry from the remote IPA, so the
# ipatool binary calls inflate() directly. Static builds already link libz (it is
# in STATIC_LINK_LIBS / -lz above). For dynamic builds, link ZLIB::ZLIB so the
# symbols and <zlib.h> resolve even when minizip (which would otherwise pull zlib)
# is absent. Linking a shared libz into a fully static binary is wrong, so this is
# gated to non-static builds.
if(NOT STATIC_BUILD AND TARGET ZLIB::ZLIB)
    target_link_libraries(ipatool PRIVATE ZLIB::ZLIB)
endif()

# ── Strip the release binary (GCC/Clang toolchains) ─────────────────────────────
# Removes the symbol/debug tables from the final executable to shrink it. MSVC is
# excluded — its debug info already goes to a separate PDB (handled above), and it
# has no `strip`. Only Release is stripped, so Debug/RelWithDebInfo keep symbols.
# On macOS, stripping invalidates the linker's ad-hoc code signature — mandatory
# on Apple silicon, where a modified unsigned binary is killed on launch — so the
# strip is followed by an ad-hoc re-sign (`codesign --sign -`). The embedded binary
# asset sections are resolved at static-link time, so dropping the symbol table
# afterwards is safe. Disable with -DSTRIP_BINARY=OFF.
option(STRIP_BINARY "Strip the release executable after linking" ON)
if(STRIP_BINARY AND NOT MSVC AND CMAKE_BUILD_TYPE STREQUAL "Release")
    if(NOT CMAKE_STRIP)
        message(STATUS "STRIP_BINARY requested but no 'strip' tool found — skipping")
    elseif(APPLE)
        add_custom_command(TARGET ipatool POST_BUILD
            COMMAND "${CMAKE_STRIP}" -x "$<TARGET_FILE:ipatool>"
            COMMAND codesign --force --sign - "$<TARGET_FILE:ipatool>"
            VERBATIM
            COMMENT "Stripping and ad-hoc re-signing ipatool")
    else()
        add_custom_command(TARGET ipatool POST_BUILD
            COMMAND "${CMAKE_STRIP}" "$<TARGET_FILE:ipatool>"
            VERBATIM
            COMMENT "Stripping ipatool")
    endif()
endif()

# ── Install ───────────────────────────────────────────────────────────────────

install(TARGETS ipatool DESTINATION bin)

# ── Helper message ────────────────────────────────────────────────────────────

message(STATUS "")
message(STATUS "=== ipatool build configuration ===")
message(STATUS "  Platform  : ${CMAKE_SYSTEM_NAME}")
message(STATUS "  Compiler  : ${CMAKE_CXX_COMPILER_ID} ${CMAKE_CXX_COMPILER_VERSION}")
message(STATUS "  CURL      : found")
message(STATUS "  minizip   : ${MINIZIP_ENABLED}")
message(STATUS "  unicorn   : ${UNICORN_LIBRARY}")
message(STATUS "  static    : ${STATIC_BUILD}")
message(STATUS "")
if(MINGW)
    message(STATUS "  Quick-start (Windows / MSYS2 MinGW-w64, single-file static):")
    message(STATUS "    pacman -S mingw-w64-x86_64-{gcc,cmake,ninja,minizip,zlib,bzip2,nlohmann-json}")
    message(STATUS "    cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DSTATIC_BUILD=ON")
    message(STATUS "    cmake --build build")
    message(STATUS "    (curl [Schannel] and unicorn [x86] are built from source → no third-party DLLs)")
elseif(WIN32)
    if(STATIC_BUILD)
        message(STATUS "  Quick-start (Windows static):")
        message(STATUS "    vcpkg install curl nlohmann-json minizip mbedtls unicorn --triplet x64-windows-static")
        message(STATUS "    cmake -B build -DCMAKE_TOOLCHAIN_FILE=%VCPKG_ROOT%/scripts/buildsystems/vcpkg.cmake -DSTATIC_BUILD=ON -DVCPKG_TARGET_TRIPLET=x64-windows-static")
        message(STATUS "    cmake --build build --config Release")
    else()
        message(STATUS "  Quick-start with vcpkg:")
        message(STATUS "    vcpkg install curl nlohmann-json minizip mbedtls unicorn --triplet x64-windows")
        message(STATUS "    cmake -B build -DCMAKE_TOOLCHAIN_FILE=%VCPKG_ROOT%/scripts/buildsystems/vcpkg.cmake")
        message(STATUS "    cmake --build build --config Release")
    endif()
elseif(APPLE)
    if(STATIC_BUILD)
        message(STATUS "  Quick-start (macOS, fully static single-file binary):")
        message(STATUS "    brew install nlohmann-json pkg-config")
        message(STATUS "    # older macOS (MacPorts): sudo port install nlohmann-json pkgconfig")
        message(STATUS "    cmake -B build -DCMAKE_BUILD_TYPE=Release -DSTATIC_BUILD=ON \\")
        message(STATUS "          -DCMAKE_OSX_ARCHITECTURES=arm64 -DCMAKE_OSX_DEPLOYMENT_TARGET=11.0")
        message(STATUS "    cmake --build build")
        message(STATUS "    (curl, mbedTLS, minizip and unicorn are built from source → no brew runtime deps)")
    else()
        message(STATUS "  Quick-start (macOS):")
        message(STATUS "    brew install curl nlohmann-json minizip mbedtls unicorn")
        message(STATUS "    # older macOS (MacPorts): sudo port install curl nlohmann-json minizip mbedtls3 unicorn  (+ -DCMAKE_PREFIX_PATH=/opt/local)")
        message(STATUS "    cmake -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build")
    endif()
else()
    message(STATUS "  Quick-start (Linux):")
    message(STATUS "    sudo apt install libcurl4-openssl-dev libmbedtls-dev nlohmann-json3-dev libminizip-dev libunicorn-dev")
    message(STATUS "    cmake -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build")
    message(STATUS "    (libunicorn-dev is optional / often unpackaged on Ubuntu — if apt can't find it, drop it; unicorn is built from source)")
endif()
message(STATUS "")
