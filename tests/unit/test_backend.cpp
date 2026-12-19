#include <gtest/gtest.h>

#include <smithos/core/backend.hpp>
#include <smithos/core/service.hpp>

#include <memory>
#include <string>
#include <vector>

using namespace smithos::core;

namespace {

class RecordingService final : public Service {
public:
    RecordingService(std::string id, std::vector<std::string>& events,
                     bool failInitialize = false, bool failStart = false,
                     int startupOrder = 0)
        : Service(std::move(id)), events_(events),
          failInitialize_(failInitialize), failStart_(failStart),
          startupOrder_(startupOrder) {}

    int startupOrder() const override { return startupOrder_; }

    Result<void> initialize() override {
        events_.push_back(id() + ".initialize");
        if (failInitialize_) {
            return Result<void>(SmithError(ErrorCategory::Service, 1, "initialize failed"));
        }
        return Result<void>(SmithError::Ok());
    }

    Result<void> start() override {
        events_.push_back(id() + ".start");
        if (failStart_) {
            return Result<void>(SmithError(ErrorCategory::Service, 2, "start failed"));
        }
        return Result<void>(SmithError::Ok());
    }

    Result<void> stop() override {
        events_.push_back(id() + ".stop");
        return Result<void>(SmithError::Ok());
    }

    Result<void> shutdown() override {
        events_.push_back(id() + ".shutdown");
        return Result<void>(SmithError::Ok());
    }

    bool isHealthy() const override { return true; }

private:
    std::vector<std::string>& events_;
    bool failInitialize_;
    bool failStart_;
    int startupOrder_;
};

void resetBackend(Backend& backend) {
    backend.shutdown();
    for (const auto& service : backend.services()) {
        backend.unregisterService(service->id());
    }
}

} // namespace

TEST(BackendTest, InitializesStartsStopsAndShutsDownServices) {
    auto& backend = Backend::instance();
    resetBackend(backend);

    std::vector<std::string> events;
    ASSERT_TRUE(backend.registerService(
        std::make_shared<RecordingService>("lifecycle-test", events)).ok());

    ASSERT_TRUE(backend.initialize().ok());
    EXPECT_FALSE(backend.isRunning());
    ASSERT_TRUE(backend.start().ok());
    EXPECT_TRUE(backend.isRunning());
    ASSERT_TRUE(backend.stop().ok());
    EXPECT_FALSE(backend.isRunning());
    ASSERT_TRUE(backend.shutdown().ok());

    const std::vector<std::string> expected = {
        "lifecycle-test.initialize",
        "lifecycle-test.start",
        "lifecycle-test.stop",
        "lifecycle-test.shutdown"
    };
    EXPECT_EQ(events, expected);

    EXPECT_TRUE(backend.unregisterService("lifecycle-test").ok());
}

TEST(BackendTest, RollsBackInitializedServicesWhenInitializationFails) {
    auto& backend = Backend::instance();
    resetBackend(backend);

    std::vector<std::string> events;
    ASSERT_TRUE(backend.registerService(
        std::make_shared<RecordingService>("a-test", events)).ok());
    ASSERT_TRUE(backend.registerService(
        std::make_shared<RecordingService>("b-test", events, true)).ok());

    EXPECT_FALSE(backend.initialize().ok());
    EXPECT_FALSE(backend.isRunning());
    EXPECT_EQ(events, (std::vector<std::string>{
        "a-test.initialize", "b-test.initialize", "b-test.shutdown", "a-test.shutdown"
    }));

    for (const auto& service : backend.services()) {
        EXPECT_TRUE(backend.unregisterService(service->id()).ok());
    }
}

TEST(BackendTest, RollsBackStartedServicesWhenAServiceFailsToStart) {
    auto& backend = Backend::instance();
    resetBackend(backend);

    std::vector<std::string> events;
    ASSERT_TRUE(backend.registerService(
        std::make_shared<RecordingService>("a-test", events)).ok());
    ASSERT_TRUE(backend.registerService(
        std::make_shared<RecordingService>("b-test", events, false, true)).ok());

    ASSERT_TRUE(backend.initialize().ok());
    EXPECT_FALSE(backend.start().ok());
    EXPECT_FALSE(backend.isRunning());
    EXPECT_EQ(events, (std::vector<std::string>{
        "a-test.initialize", "b-test.initialize",
        "a-test.start", "b-test.start", "b-test.stop", "a-test.stop"
    }));

    EXPECT_TRUE(backend.shutdown().ok());
    for (const auto& service : backend.services()) {
        EXPECT_TRUE(backend.unregisterService(service->id()).ok());
    }
}

TEST(BackendTest, HonorsServiceStartupOrderAndReversesItForShutdown) {
    auto& backend = Backend::instance();
    resetBackend(backend);

    std::vector<std::string> events;
    // Register in reverse dependency order and use IDs whose lexical order
    // would also put the manager first. Explicit lifecycle order must win.
    ASSERT_TRUE(backend.registerService(
        std::make_shared<RecordingService>("a-manager", events, false, false, 100)).ok());
    ASSERT_TRUE(backend.registerService(
        std::make_shared<RecordingService>("z-security", events, false, false, -100)).ok());

    ASSERT_TRUE(backend.initialize().ok());
    ASSERT_TRUE(backend.start().ok());
    ASSERT_TRUE(backend.stop().ok());
    ASSERT_TRUE(backend.shutdown().ok());

    EXPECT_EQ(events, (std::vector<std::string>{
        "z-security.initialize", "a-manager.initialize",
        "z-security.start", "a-manager.start",
        "a-manager.stop", "z-security.stop",
        "a-manager.shutdown", "z-security.shutdown"
    }));

    EXPECT_TRUE(backend.unregisterService("a-manager").ok());
    EXPECT_TRUE(backend.unregisterService("z-security").ok());
}
