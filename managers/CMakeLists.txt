add_library(smithos_managers STATIC
    src/manager_service.cpp
    src/filesystem_manager.cpp
    src/application_manager.cpp
    src/process_manager.cpp
    src/service_manager.cpp
    src/hardware_monitor.cpp
    src/network_manager.cpp
    src/power_manager.cpp
)

target_include_directories(smithos_managers PUBLIC
    ${CMAKE_SOURCE_DIR}/managers/include
    ${CMAKE_SOURCE_DIR}/core/include
    ${CMAKE_SOURCE_DIR}/system/include
    ${CMAKE_SOURCE_DIR}/ipc/include
    ${CMAKE_SOURCE_DIR}/security/include
)

target_link_libraries(smithos_managers PUBLIC
    smithos_core
    smithos_system
    smithos_ipc
    smithos_security
)

set_target_properties(smithos_managers PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    OUTPUT_NAME smithos_managers
)
