add_library(smithos_ipc STATIC
    src/dbus.cpp
    src/session_broker_protocol.cpp
    src/session_broker_listener.cpp
    src/session_broker_server.cpp
    src/session_broker_client.cpp
    src/logind_session.cpp
)

target_include_directories(smithos_ipc PUBLIC
    ${CMAKE_SOURCE_DIR}/ipc/include
    ${CMAKE_SOURCE_DIR}/core/include
)

target_link_libraries(smithos_ipc PUBLIC
    smithos_core
    dbus-1
    PkgConfig::SYSTEMD
)

set_target_properties(smithos_ipc PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    OUTPUT_NAME smithos_ipc
)
