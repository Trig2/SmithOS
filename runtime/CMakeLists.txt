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

add_executable(smithos-daemon
    src/main.cpp
)

# Per-user graphical-session launch broker. It is a separate unprivileged
# process and is never started by the privileged backend daemon.
add_executable(smithos-session-broker
    src/session_broker_main.cpp
)
target_link_libraries(smithos-session-broker PRIVATE
    smithos_ipc
)
set_target_properties(smithos-session-broker PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    OUTPUT_NAME smithos-session-broker
)

target_link_libraries(smithos-daemon PRIVATE
    smithos_runtime
)

set_target_properties(smithos-daemon PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    OUTPUT_NAME smithos-daemon
)

set_target_properties(smithos_runtime PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    OUTPUT_NAME smithos_runtime
)

# Install the backend daemon and its system service definition.
install(TARGETS smithos-daemon
    RUNTIME DESTINATION lib/smithos
)
install(TARGETS smithos-session-broker
    RUNTIME DESTINATION lib/smithos
)
# Do not install/enable a user-manager singleton for the launch broker yet.
# A systemd --user service is per UID, not per graphical logind session, and
# therefore cannot safely select the caller's session when the same UID has
# multiple graphical sessions. Keep the prototype unit in packaging/ for
# reference until a session-bound activation mechanism is implemented.
install(FILES ${CMAKE_SOURCE_DIR}/packaging/systemd/smithos-backend.service
    DESTINATION lib/systemd/system
)
install(FILES ${CMAKE_SOURCE_DIR}/packaging/dbus-1/system.d/org.smithos.conf
    DESTINATION share/dbus-1/system.d
)
install(FILES ${CMAKE_SOURCE_DIR}/security/polkit/org.smithos.policy
    DESTINATION share/polkit-1/actions
)
