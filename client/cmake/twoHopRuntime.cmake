# Package the small, explicitly allowlisted server source context. Credentials,
# profiles, local build outputs and unrelated application sources never enter it.
find_package(Python3 REQUIRED COMPONENTS Interpreter)
set(TWO_HOP_PACKAGE_SCRIPT "${CMAKE_CURRENT_LIST_DIR}/../../scripts/package-two-hop-runtime.py")
set(TWO_HOP_REPOSITORY "${CMAKE_CURRENT_LIST_DIR}/../..")
file(GLOB TWO_HOP_RUNTIME_INPUTS CONFIGURE_DEPENDS
    "${TWO_HOP_REPOSITORY}/native/routing/cmd/amnezia-two-hop-health/*.go"
    "${TWO_HOP_REPOSITORY}/native/routing/cmd/amnezia-two-hop-bridge/*.go"
    "${TWO_HOP_REPOSITORY}/native/routing/twohophealth/*.go"
    "${TWO_HOP_REPOSITORY}/native/routing/serverbridge/*.go"
    "${TWO_HOP_REPOSITORY}/client/server_scripts/two_hop/*.py")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    ${TWO_HOP_RUNTIME_INPUTS}
    "${TWO_HOP_PACKAGE_SCRIPT}"
    "${TWO_HOP_REPOSITORY}/client/server_scripts/two_hop/modules.json"
    "${TWO_HOP_REPOSITORY}/native/routing/go.mod"
    "${TWO_HOP_REPOSITORY}/native/routing/go.sum"
    "${TWO_HOP_REPOSITORY}/recipes/amnezia-xray-bindings/patches/0001-preserve-udp-datagrams.patch"
    "${TWO_HOP_REPOSITORY}/client/server_scripts/two_hop/Dockerfile.runtime")
set(TWO_HOP_RUNTIME_QRC "${CMAKE_CURRENT_BINARY_DIR}/two-hop-runtime.qrc")
# Optional CI-published prebuilt runtime image mapping (source digest -> pinned
# ghcr.io ref). Absent in local/dev builds; the installer then always builds
# the runtime image on the target host from the packaged public context.
set(TWO_HOP_PREBUILT_IMAGES "${TWO_HOP_REPOSITORY}/client/server_scripts/two_hop/prebuilt-images.json"
    CACHE FILEPATH "Prebuilt two-hop runtime image mapping")
set(TWO_HOP_PREBUILT_ARGS "")
if(EXISTS "${TWO_HOP_PREBUILT_IMAGES}")
    set(TWO_HOP_PREBUILT_ARGS --prebuilt-images "${TWO_HOP_PREBUILT_IMAGES}")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${TWO_HOP_PREBUILT_IMAGES}")
endif()
execute_process(
    COMMAND "${Python3_EXECUTABLE}" "${TWO_HOP_PACKAGE_SCRIPT}"
        --repository "${TWO_HOP_REPOSITORY}"
        --output "${CMAKE_CURRENT_BINARY_DIR}/two-hop-runtime-context.tar.gz"
        --qrc "${TWO_HOP_RUNTIME_QRC}"
        ${TWO_HOP_PREBUILT_ARGS}
    RESULT_VARIABLE TWO_HOP_PACKAGE_RESULT)
if(NOT TWO_HOP_PACKAGE_RESULT EQUAL 0)
    message(FATAL_ERROR "Failed to package the public two-hop runtime context")
endif()
