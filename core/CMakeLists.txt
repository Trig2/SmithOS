add_library(smithos_core STATIC
    src/error.cpp
    src/logging.cpp
    src/config.cpp
    src/service.cpp
    src/backend.cpp
)

target_include_directories(smithos_core PUBLIC
    ${CMAKE_SOURCE_DIR}/core/include
)

target_link_libraries(smithos_core PUBLIC
)

set_target_properties(smithos_core PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    OUTPUT_NAME smithos_core
)
