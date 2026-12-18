add_library(smithos_runtime STATIC
    src/backend_composition.cpp
)

target_include_directories(smithos_runtime PUBLIC
    ${CMAKE_SOURCE_DIR}/runtime/include
    ${CMAKE_SOURCE_DIR}/core/include
    ${CMAKE_SOURCE_DIR}/managers/include
    ${CMAKE_SOURCE_DIR}/security/include
)

target_link_libraries(smithos_runtime PUBLIC
    smithos_core
    smithos_managers
    smithos_security
)

set_target_properties(smithos_runtime PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    OUTPUT_NAME smithos_runtime
)
