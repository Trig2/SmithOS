#include <gtest/gtest.h>

#include "smithos/security/approval_request_factory.hpp"

using smithos::ipc::DBusValue;
using smithos::security::ApprovalRequestFactory;

TEST(ApprovalRequestFactoryTest, BindsTrustedIdentityOperationAndTypedArguments) {
    const std::vector<DBusValue> arguments{
        std::string("/tmp/report.txt"), int32_t{7}, true
    };

    auto request = ApprovalRequestFactory::fromTypedCall(
        "smith-ai:session-42", "filesystem.delete", arguments);

    ASSERT_TRUE(request.ok());
    EXPECT_EQ(request.value().requesterPrincipal, "smith-ai:session-42");
    EXPECT_EQ(request.value().operation, "filesystem.delete");
    EXPECT_EQ(request.value().arguments,
              smithos::ipc::canonicalizeArguments(arguments));
    EXPECT_EQ(request.value().lifetime, std::chrono::seconds{60});
}

TEST(ApprovalRequestFactoryTest, PreservesTypeDifferencesInCanonicalArguments) {
    const auto stringArgument = ApprovalRequestFactory::fromTypedCall(
        "smith-ai:session-42", "test.operation", {std::string("7")});
    const auto integerArgument = ApprovalRequestFactory::fromTypedCall(
        "smith-ai:session-42", "test.operation", {int32_t{7}});

    ASSERT_TRUE(stringArgument.ok());
    ASSERT_TRUE(integerArgument.ok());
    EXPECT_NE(stringArgument.value().arguments, integerArgument.value().arguments);
}

TEST(ApprovalRequestFactoryTest, RejectsMissingTrustedIdentityOrOperation) {
    EXPECT_FALSE(ApprovalRequestFactory::fromTypedCall(
        "", "filesystem.delete", {}).ok());
    EXPECT_FALSE(ApprovalRequestFactory::fromTypedCall(
        "smith-ai:session-42", "", {}).ok());
}

TEST(ApprovalRequestFactoryTest, RejectsInvalidLifetime) {
    EXPECT_FALSE(ApprovalRequestFactory::fromTypedCall(
        "smith-ai:session-42", "filesystem.delete", {},
        std::chrono::seconds{0}).ok());
    EXPECT_FALSE(ApprovalRequestFactory::fromTypedCall(
        "smith-ai:session-42", "filesystem.delete", {},
        std::chrono::minutes{6}).ok());
}

