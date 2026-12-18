include_guard(GLOBAL)

set(DEVOUR_ANDROID_COMBINED_GO_LIBRARY "" CACHE FILEPATH
    "Reviewed single Go runtime containing Android WG, AWG and sing-box adapters")
set(DEVOUR_ANDROID_COMBINED_GO_MANIFEST "" CACHE FILEPATH
    "Measured source and toolchain receipt for the single Android Go runtime")

function(devour_validate_android_combined_go_engines)
    if(NOT ANDROID OR NOT DEVOUR_ANDROID_ABI STREQUAL "arm64-v8a")
        message(FATAL_ERROR "Combined Go runtime is Android arm64-only")
    endif()
    foreach(input IN ITEMS DEVOUR_ANDROID_COMBINED_GO_LIBRARY DEVOUR_ANDROID_COMBINED_GO_MANIFEST)
        if(NOT IS_ABSOLUTE "${${input}}" OR NOT EXISTS "${${input}}" OR
           IS_DIRECTORY "${${input}}" OR IS_SYMLINK "${${input}}" OR
           "${${input}}" MATCHES "^[Ww]:|^[/\\][/\\]")
            message(FATAL_ERROR "Combined Go runtime requires a regular local absolute ${input}")
        endif()
    endforeach()
    # This candidate is admitted by measured bytes, never a self-authored
    # manifest claiming a new arbitrary library is the previous pinned engine.
    # android-0.2.4: device routing rules + traffic journal (ROADMAP 18/19) on the sing-box Xray engine.
    # 0.5.6 phase A: rebuild adds shared packet journal capture and v2 JNI.
    # 0.6.10: rebuild includes the updated routing rules and JNI handoff.
    # 0.6.11 security refresh: Go 1.26.12 and the reviewed dependency graph.
    file(SHA256 "${DEVOUR_ANDROID_COMBINED_GO_MANIFEST}" manifest_hash)
    if(NOT manifest_hash STREQUAL "750a16836e34886232ef9910ac8e8a3ba444941a6dbc680428adce6f4627b8a9")
        message(FATAL_ERROR "Combined Go manifest differs from the reviewed receipt")
    endif()
    file(SHA256 "${DEVOUR_ANDROID_COMBINED_GO_LIBRARY}" library_hash)
    file(SIZE "${DEVOUR_ANDROID_COMBINED_GO_LIBRARY}" library_bytes)
    if(NOT library_hash STREQUAL "7134ee8ef3677009fc5dfbd0a81beb04f64e45c0c7ffb56ac0ae26432cd4e09a" OR
       NOT library_bytes EQUAL 48619856)
        message(FATAL_ERROR "Combined Go library bytes/hash differ from the reviewed A4 candidate")
    endif()
    file(READ "${DEVOUR_ANDROID_COMBINED_GO_LIBRARY}" elf LIMIT 20 HEX)
    if(NOT elf STREQUAL "7f454c460201010000000000000000000300b700")
        message(FATAL_ERROR "Combined Go candidate is not AArch64 ELF64 shared object")
    endif()
    file(READ "${DEVOUR_ANDROID_COMBINED_GO_MANIFEST}" receipt)
    foreach(expected IN ITEMS "contract|RBGO0001" "abi|arm64-v8a" "apiLevel|28"
            "library|libdevour-go-engines.so" "goVersion|1.26.12" "ndkRevision|27.2.12479018"
            "goExecutableSha256|a8fad7a4f4d426b19d6b2e6def4f2b244f1829aabfc68c80ea315e59f6210665"
            "singleGoRuntime|ON" "acceptance|CANDIDATE_ONLY_NOT_DEVICE_ACCEPTED")
        string(REPLACE "|" ";" pair "${expected}")
        list(GET pair 0 field)
        list(GET pair 1 pin)
        string(JSON actual GET "${receipt}" "${field}")
        if(NOT actual STREQUAL pin)
            message(FATAL_ERROR "Combined Go runtime receipt field mismatch: ${field}")
        endif()
    endforeach()
    get_filename_component(root "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/.." REALPATH)
    # Re-hash adapters and complete staged/original source inventories. The
    # receipt explicitly distinguishes measured bytes from a fresh Git check.
    string(JSON count LENGTH "${receipt}" adapterInputs)
    math(EXPR last "${count} - 1")
    foreach(index RANGE 0 ${last})
        string(JSON path MEMBER "${receipt}" adapterInputs ${index})
        string(JSON expected GET "${receipt}" adapterInputs "${path}")
        devour_combined_go_verify_source("${root}" "${path}" "${expected}")
    endforeach()
    string(JSON count LENGTH "${receipt}" sourceInventories)
    math(EXPR last "${count} - 1")
    foreach(index RANGE 0 ${last})
        string(JSON path GET "${receipt}" sourceInventories ${index} path)
        string(JSON expected GET "${receipt}" sourceInventories ${index} sha256)
        devour_combined_go_verify_source("${root}" "${path}" "${expected}")
        file(READ "${root}/${path}" inventory)
        string(JSON files LENGTH "${inventory}")
        math(EXPR last_file "${files} - 1")
        foreach(file_index RANGE 0 ${last_file})
            string(JSON source MEMBER "${inventory}" ${file_index})
            string(JSON source_hash GET "${inventory}" "${source}")
            devour_combined_go_verify_source("${root}" "${source}" "${source_hash}")
        endforeach()
    endforeach()
    message(STATUS "Combined Android Go runtime A4: exact binary, receipt and source bytes verified")
endfunction()

function(devour_combined_go_verify_source root path expected)
    if(IS_ABSOLUTE "${path}" OR path MATCHES "(^|/)\\.\\.(/|$)|\\\\|(^|/)(secrets|[.]env)(/|$)|[.](key|pem|pfx)$")
        message(FATAL_ERROR "Unsafe combined Go receipt source path")
    endif()
    set(candidate "${root}/${path}")
    file(REAL_PATH "${candidate}" actual_path)
    cmake_path(IS_PREFIX root "${actual_path}" NORMALIZE inside_root)
    if(NOT inside_root OR NOT EXISTS "${candidate}" OR IS_DIRECTORY "${candidate}" OR IS_SYMLINK "${candidate}")
        message(FATAL_ERROR "Combined Go receipt source missing or outside snapshot: ${path}")
    endif()
    file(SHA256 "${candidate}" actual)
    if(NOT actual STREQUAL expected)
        message(FATAL_ERROR "Combined Go source bytes changed: ${path}")
    endif()
endfunction()
