add_library(smithos_storage STATIC
    src/database.cpp
)

target_include_directories(smithos_storage PUBLIC
    ${CMAKE_SOURCE_DIR}/storage/include
    ${CMAKE_SOURCE_DIR}/core/include
)

target_link_libraries(smithos_storage PUBLIC
    smithos_core
    SQLite::SQLite3
)

set_target_properties(smithos_storage PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    OUTPUT_NAME smithos_storage
)
