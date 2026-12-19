add_executable(smithos_tests
    unit/test_error.cpp
    unit/test_backend.cpp
    unit/test_backend_composition.cpp
    unit/test_logging.cpp
    unit/test_config.cpp
    unit/test_database.cpp
    unit/test_dbus.cpp
    unit/test_session_broker_protocol.cpp
    unit/test_session_broker_listener.cpp
    unit/test_session_broker_server.cpp
    unit/test_session_broker_client.cpp
    unit/test_logind_session.cpp
    unit/test_permission_manager.cpp
    unit/test_audit_logger.cpp
    unit/test_approval_manager.cpp
    unit/test_approval_broker.cpp
    unit/test_approval_execution_gate.cpp
    unit/test_approval_dispatcher.cpp
    unit/test_approval_request_factory.cpp
    unit/test_security_runtime.cpp
    unit/test_polkit_approval_authenticator.cpp
    unit/test_system_agent.cpp
    unit/test_filesystem_manager.cpp
    unit/test_application_manager.cpp
    unit/test_application_runtime_types.cpp
    unit/test_application_registry.cpp
    unit/test_application_catalog.cpp
    unit/test_application_execution_coordinator.cpp
    unit/test_application_execution_approval_observer.cpp
    unit/test_application_lifecycle_monitor.cpp
    unit/test_application_termination_controller.cpp
    unit/test_application_isolation.cpp
    unit/test_process_manager.cpp
    unit/test_service_manager.cpp
    unit/test_hardware_monitor.cpp
    unit/test_network_manager.cpp
    unit/test_power_manager.cpp
)

target_include_directories(smithos_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/core/include
    ${CMAKE_SOURCE_DIR}/storage/include
    ${CMAKE_SOURCE_DIR}/ipc/include
    ${CMAKE_SOURCE_DIR}/system/include
    ${CMAKE_SOURCE_DIR}/security/include
    ${CMAKE_SOURCE_DIR}/managers/include
    ${CMAKE_SOURCE_DIR}/runtime/include
)

target_link_libraries(smithos_tests PRIVATE
    smithos_core
    smithos_storage
    smithos_ipc
    smithos_system
    smithos_security
    smithos_managers
    smithos_runtime
    GTest::gtest_main
    GTest::gtest
)

set_target_properties(smithos_tests PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    OUTPUT_NAME smithos_tests
)

include(GoogleTest)
gtest_discover_tests(smithos_tests)
