#include <gtest/gtest.h>

#include "smithos/runtime/application_runtime_types.hpp"

using namespace smithos::runtime;

TEST(ApplicationRuntimeTypesTest, ParsesSafeApplicationIds) {
    auto valid = ApplicationId::parse("org.example.Editor-2_test");
    ASSERT_TRUE(valid.ok());
    EXPECT_EQ(valid.value().value(), "org.example.Editor-2_test");

    EXPECT_FALSE(ApplicationId::parse("").ok());
    EXPECT_FALSE(ApplicationId::parse("../outside").ok());
    EXPECT_FALSE(ApplicationId::parse("nested/app").ok());
    EXPECT_FALSE(ApplicationId::parse("bad name").ok());
    EXPECT_FALSE(ApplicationId::parse(std::string(256, 'a')).ok());
}

TEST(ApplicationRuntimeTypesTest, ParsesBoundedOpaqueCorrelationIds) {
    auto valid = LaunchCorrelationId::parse("launch-2026_12.19-A1");
    ASSERT_TRUE(valid.ok());
    EXPECT_EQ(valid.value().value(), "launch-2026_12.19-A1");

    EXPECT_FALSE(LaunchCorrelationId::parse("").ok());
    EXPECT_FALSE(LaunchCorrelationId::parse("contains spaces").ok());
    EXPECT_FALSE(LaunchCorrelationId::parse(std::string(129, 'x')).ok());
}

TEST(ApplicationRuntimeTypesTest, DefinesOnlyLegalExecutionTransitions) {
    using State = ApplicationExecutionState;

    EXPECT_TRUE(canTransition(State::LaunchPending, State::Starting));
    EXPECT_TRUE(canTransition(State::LaunchPending, State::Failed));
    EXPECT_TRUE(canTransition(State::Starting, State::Running));
    EXPECT_TRUE(canTransition(State::Starting, State::Failed));
    EXPECT_TRUE(canTransition(State::Running, State::StopPending));
    EXPECT_TRUE(canTransition(State::Running, State::Exited));
    EXPECT_TRUE(canTransition(State::StopPending, State::Exited));
    EXPECT_TRUE(canTransition(State::StopPending, State::Failed));

    EXPECT_FALSE(canTransition(State::LaunchPending, State::Running));
    EXPECT_FALSE(canTransition(State::Starting, State::StopPending));
    EXPECT_FALSE(canTransition(State::Exited, State::Running));
    EXPECT_FALSE(canTransition(State::Failed, State::Starting));
    EXPECT_FALSE(canTransition(State::Exited, State::Exited));
    EXPECT_FALSE(canTransition(State::Failed, State::Failed));
}

TEST(ApplicationRuntimeTypesTest, IdentifiesTerminalStates) {
    using State = ApplicationExecutionState;

    EXPECT_FALSE(isTerminal(State::LaunchPending));
    EXPECT_FALSE(isTerminal(State::Starting));
    EXPECT_FALSE(isTerminal(State::Running));
    EXPECT_FALSE(isTerminal(State::StopPending));
    EXPECT_TRUE(isTerminal(State::Exited));
    EXPECT_TRUE(isTerminal(State::Failed));
}

TEST(ApplicationRuntimeTypesTest, RequiresCompleteProcessIncarnation) {
    EXPECT_FALSE((ProcessIncarnation{1234, 0}).valid());
    EXPECT_FALSE((ProcessIncarnation{1, 99}).valid());
    EXPECT_FALSE((ProcessIncarnation{-1, 99}).valid());
    EXPECT_TRUE((ProcessIncarnation{1234, 99}).valid());
}

TEST(ApplicationRuntimeTypesTest, BuildsMetadataWithoutExecutableCommandText) {
    auto id = ApplicationId::parse("org.example.Editor");
    ASSERT_TRUE(id.ok());

    ApplicationMetadata metadata{
        id.value(),
        "Example Editor",
        "/usr/share/applications/org.example.Editor.desktop",
        true,
        7
    };

    EXPECT_EQ(metadata.id.value(), "org.example.Editor");
    EXPECT_EQ(metadata.displayName, "Example Editor");
    EXPECT_TRUE(metadata.launchable);
    EXPECT_EQ(metadata.revision, 7u);
}
