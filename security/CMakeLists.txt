add_library(smithos_security STATIC
    src/permission_manager.cpp
    src/audit_logger.cpp
    src/approval_manager.cpp
    src/approval_broker.cpp
    src/approval_execution_gate.cpp
    src/approval_dispatcher.cpp
    src/polkit_authority.cpp
    src/polkit_approval_authenticator.cpp
    src/approval_service.cpp
    src/approval_request_factory.cpp
    src/security_runtime.cpp
)

target_include_directories(smithos_security PUBLIC
    ${CMAKE_SOURCE_DIR}/security/include
    ${CMAKE_SOURCE_DIR}/core/include
    ${CMAKE_SOURCE_DIR}/storage/include
    ${CMAKE_SOURCE_DIR}/ipc/include
)

target_link_libraries(smithos_security PUBLIC
    smithos_core
    smithos_storage
    smithos_ipc
    ${POLKIT_GOBJECT_1_LIBRARIES}
)

target_include_directories(smithos_security PUBLIC
    ${POLKIT_GOBJECT_1_INCLUDE_DIRS}
)

set_target_properties(smithos_security PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    OUTPUT_NAME smithos_security
)

# Install the PolicyKit action used by PolkitApprovalAuthenticator.
include(GNUInstallDirs)
install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/polkit/org.smithos.policy
    DESTINATION ${CMAKE_INSTALL_DATADIR}/polkit-1/actions)
