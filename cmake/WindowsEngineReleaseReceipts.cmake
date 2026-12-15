include_guard(GLOBAL)

function(devour_verify_windows_engine_release_receipt receipt contract)
    set(pinned_sha256 "${DEVOUR_WINDOWS_ENGINE_RELEASE_${contract}_RECEIPT_SHA256}")
    string(SHA256 actual_sha256 "${receipt}")
    if(NOT actual_sha256 STREQUAL pinned_sha256)
        message(FATAL_ERROR "${contract} Windows release receipt differs from the reviewed digest")
    endif()

    foreach(field IN ITEMS contract goVersion goExecutableSha256 goArchive goArchiveBytes goArchiveSha256
            platform signature authenticode acceptance goOpenPgpLinked reproducibilityVerified buildCount)
        string(JSON receipt_${field} GET "${receipt}" "${field}")
    endforeach()
    string(JSON openpgp_type TYPE "${receipt}" goOpenPgpLinked)
    string(JSON reproducibility_type TYPE "${receipt}" reproducibilityVerified)
    if(NOT receipt_contract STREQUAL contract OR NOT receipt_platform STREQUAL "windows" OR
       NOT receipt_goVersion STREQUAL DEVOUR_WINDOWS_ENGINE_RELEASE_GO_VERSION OR
       NOT receipt_goExecutableSha256 STREQUAL DEVOUR_WINDOWS_ENGINE_RELEASE_GO_EXECUTABLE_SHA256 OR
       NOT receipt_goArchive STREQUAL DEVOUR_WINDOWS_ENGINE_RELEASE_GO_ARCHIVE OR
       NOT receipt_goArchiveBytes EQUAL DEVOUR_WINDOWS_ENGINE_RELEASE_GO_ARCHIVE_BYTES OR
       NOT receipt_goArchiveSha256 STREQUAL DEVOUR_WINDOWS_ENGINE_RELEASE_GO_ARCHIVE_SHA256 OR
       NOT receipt_signature STREQUAL "VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD" OR
       NOT receipt_authenticode STREQUAL "NOT_SIGNED_REPRODUCIBLE_SOURCE_BUILD" OR
       NOT receipt_acceptance STREQUAL "ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED" OR
       NOT openpgp_type STREQUAL "BOOLEAN" OR receipt_goOpenPgpLinked OR
       NOT reproducibility_type STREQUAL "BOOLEAN" OR NOT receipt_reproducibilityVerified OR
       NOT receipt_buildCount EQUAL 2)
        message(FATAL_ERROR "${contract} Windows release requires its recorded reproducibility and symbol audit")
    endif()
    if(contract STREQUAL "RXRY0005")
        set(staging_path "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../${DEVOUR_XRAY_WINDOWS_STAGING_RECORD}")
        file(SIZE "${staging_path}" staging_bytes)
        file(SHA256 "${staging_path}" staging_sha256)
        if(NOT staging_bytes EQUAL DEVOUR_XRAY_WINDOWS_STAGING_RECORD_BYTES OR
           NOT staging_sha256 STREQUAL DEVOUR_XRAY_WINDOWS_STAGING_RECORD_SHA256)
            message(FATAL_ERROR "RXRY0005 staging record differs from the reviewed digest")
        endif()
        file(READ "${staging_path}" staging)
        string(JSON staged_contract GET "${staging}" contract)
        string(JSON base_files GET "${staging}" baseTree 0)
        string(JSON base_sha256 GET "${staging}" baseTree 1)
        string(JSON staged_files GET "${staging}" stageTree 0)
        string(JSON staged_sha256 GET "${staging}" stageTree 1)
        string(JSON receipt_files GET "${receipt}" sourceTreeFiles)
        string(JSON receipt_sha256 GET "${receipt}" sourceTreeDigest)
        if(NOT staged_contract STREQUAL contract OR
           NOT base_files EQUAL DEVOUR_XRAY_WINDOWS_CHECKOUT_TREE_FILES OR
           NOT base_sha256 STREQUAL DEVOUR_XRAY_WINDOWS_CHECKOUT_TREE_DIGEST OR
           NOT staged_files EQUAL receipt_files OR NOT staged_sha256 STREQUAL receipt_sha256)
            message(FATAL_ERROR "RXRY0005 staging record does not bind the reviewed checkout and receipt")
        endif()
    endif()
endfunction()

function(devour_verify_windows_engine_release_file receipt path bytes_field sha256_field)
    if(NOT EXISTS "${path}" OR IS_DIRECTORY "${path}")
        message(FATAL_ERROR "Windows engine release file is missing: '${path}'")
    endif()
    string(JSON expected_bytes GET "${receipt}" "${bytes_field}")
    string(JSON expected_sha256 GET "${receipt}" "${sha256_field}")
    file(SIZE "${path}" actual_bytes)
    file(SHA256 "${path}" actual_sha256)
    if(NOT actual_bytes EQUAL expected_bytes OR NOT actual_sha256 STREQUAL expected_sha256)
        message(FATAL_ERROR "Windows engine release file does not match the reviewed receipt: '${path}'")
    endif()
endfunction()
