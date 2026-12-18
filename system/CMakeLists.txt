add_library(smithos_system STATIC
    src/agent.cpp
    src/filesystem_capability.cpp
    src/process_capability.cpp
    src/application_capability.cpp
    src/service_capability.cpp
    src/hardware_capability.cpp
)

target_include_directories(smithos_system PUBLIC
    ${CMAKE_SOURCE_DIR}/system/include
    ${CMAKE_SOURCE_DIR}/core/include
    ${CMAKE_SOURCE_DIR}/ipc/include
    ${CMAKE_SOURCE_DIR}/storage/include
)

target_link_libraries(smithos_system PUBLIC
    smithos_core
    smithos_ipc
    smithos_storage
)

set_target_properties(smithos_system PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    OUTPUT_NAME smithos_system
)
