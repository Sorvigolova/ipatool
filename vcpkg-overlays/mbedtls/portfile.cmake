if(VCPKG_TARGET_IS_WINDOWS)
    vcpkg_check_linkage(ONLY_STATIC_LIBRARY) # https://github.com/Mbed-TLS/mbedtls/issues/470
endif()

# Качаем официальный архив релиза (он уже содержит подмодуль tf-psa-crypto и framework)
vcpkg_download_distfile(ARCHIVE
    URLS "https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-${VERSION}/mbedtls-${VERSION}.tar.bz2"
    FILENAME "mbedtls-${VERSION}.tar.bz2"
    SHA512 f77461973f34bdcd933493d796ce35acdd678d190d2eec8a90363f5e8eeb2aaac33a247a879bd9f3977baa1e5ef6018e359ea9b7d951d60dcf2604e134e7637b
)

vcpkg_extract_source_archive(
    SOURCE_PATH
    ARCHIVE "${ARCHIVE}"
)

vcpkg_check_features(
    OUT_FEATURE_OPTIONS FEATURE_OPTIONS
    FEATURES
        pthreads    LINK_WITH_PTHREAD
)

string(COMPARE EQUAL "${VCPKG_LIBRARY_LINKAGE}" "dynamic" USE_SHARED_MBEDTLS_LIBRARY)
string(COMPARE EQUAL "${VCPKG_LIBRARY_LINKAGE}" "static" USE_STATIC_MBEDTLS_LIBRARY)

vcpkg_cmake_configure(
    SOURCE_PATH "${SOURCE_PATH}"
    OPTIONS
        ${FEATURE_OPTIONS}
        -DENABLE_TESTING=OFF
        -DENABLE_PROGRAMS=OFF
        -DMBEDTLS_FATAL_WARNINGS=FALSE
        -DUSE_SHARED_MBEDTLS_LIBRARY=${USE_SHARED_MBEDTLS_LIBRARY}
        -DUSE_STATIC_MBEDTLS_LIBRARY=${USE_STATIC_MBEDTLS_LIBRARY}
    OPTIONS_DEBUG
        -DINSTALL_MBEDTLS_HEADERS=OFF
)

vcpkg_cmake_install()
vcpkg_copy_pdbs()

if(LINK_WITH_PTHREAD AND VCPKG_TARGET_IS_WINDOWS AND NOT VCPKG_TARGET_IS_MINGW)
    if(EXISTS "${CURRENT_PACKAGES_DIR}/lib/pkgconfig/tfpsacrypto.pc")
        file(APPEND "${CURRENT_PACKAGES_DIR}/lib/pkgconfig/tfpsacrypto.pc" "Libs.private: -lpthreadVC3\n")
    endif()
    if(NOT VCPKG_BUILD_TYPE AND EXISTS "${CURRENT_PACKAGES_DIR}/debug/lib/pkgconfig/tfpsacrypto.pc")
        file(APPEND "${CURRENT_PACKAGES_DIR}/debug/lib/pkgconfig/tfpsacrypto.pc" "Libs.private: -lpthreadVC3d\n")
    endif()
endif()

vcpkg_fixup_pkgconfig()
vcpkg_cmake_config_fixup(CONFIG_PATH "lib/cmake/MbedTLS")

if(LINK_WITH_PTHREAD)
    if(EXISTS "${CURRENT_PACKAGES_DIR}/include/tf-psa-crypto/build_info.h")
        vcpkg_replace_string("${CURRENT_PACKAGES_DIR}/include/tf-psa-crypto/build_info.h" "#ifdef LINK_WITH_PTHREAD" "#if 1" IGNORE_UNCHANGED)
    endif()
    file(COPY "${CMAKE_CURRENT_LIST_DIR}/vcpkg-cmake-wrapper.cmake" DESTINATION "${CURRENT_PACKAGES_DIR}/share/${PORT}")
endif()

file(COPY "${CMAKE_CURRENT_LIST_DIR}/usage" DESTINATION "${CURRENT_PACKAGES_DIR}/share/${PORT}")
vcpkg_install_copyright(FILE_LIST "${SOURCE_PATH}/LICENSE")
