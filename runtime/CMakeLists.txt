add_library(smithos_runtime STATIC
    src/backend_composition.cpp
    src/application_catalog.cpp
    src/application_execution_coordinator.cpp
    src/security_runtime_application_launcher.cpp
    src/application_execution_runtime_service.cpp
    src/application_execution_approval_observer.cpp
    src/application_lifecycle_monitor.cpp
    src/application_termination_controller.cpp
    src/application_isolation.cpp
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
    PkgConfig::SYSTEMD
)

add_executable(smithos-daemon
    src/main.cpp
)

# Per-user graphical-session launch broker. It is a separate unprivileged
# process and is never started by the privileged backend daemon.
add_executable(smithos-session-broker
    src/session_broker_main.cpp
)

# Fixed unprivileged pre-exec guard: applies no_new_privs and bounded
# per-process resource limits before execve() of the desktop application.
add_executable(smithos-app-exec-guard
    src/application_exec_guard.cpp
)
set_target_properties(smithos-app-exec-guard PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    OUTPUT_NAME smithos-app-exec-guard
)
target_link_libraries(smithos-session-broker PRIVATE
    smithos_ipc
    Threads::Threads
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
    RUNTIME DESTINATION /usr/lib/smithos
)
install(TARGETS smithos-app-exec-guard
    RUNTIME DESTINATION /usr/lib/smithos
)
install(PROGRAMS ${CMAKE_SOURCE_DIR}/packaging/autostart/smithos-session-broker-supervisor
    DESTINATION /usr/lib/smithos
)
# Start one broker from each graphical desktop session's XDG autostart
# manager. The broker derives its session from its own PID via logind; it does
# not accept a session ID or runtime path from this desktop entry. This avoids
# the per-UID singleton semantics of systemd --user.
install(FILES ${CMAKE_SOURCE_DIR}/packaging/autostart/smithos-session-broker.desktop
    DESTINATION /etc/xdg/autostart
)
# Keep the prototype systemd user unit out of installation: a user manager is
# shared across sessions and cannot provide the required per-session boundary.
install(FILES ${CMAKE_SOURCE_DIR}/packaging/systemd/smithos-backend.service
    DESTINATION lib/systemd/system
)
install(FILES ${CMAKE_SOURCE_DIR}/packaging/dbus-1/system.d/org.smithos.conf
    DESTINATION share/dbus-1/system.d
)
install(FILES ${CMAKE_SOURCE_DIR}/security/polkit/org.smithos.policy
    DESTINATION share/polkit-1/actions
)
