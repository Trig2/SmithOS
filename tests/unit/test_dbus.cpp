#include <gtest/gtest.h>

#include <cstdint>
#include <string>
#include <vector>

#include "smithos/ipc/dbus.hpp"

using smithos::ipc::DBusMethodInfo;
using smithos::ipc::DBusValue;

TEST(DBusValueTest, RepresentsSupportedScalarAndArrayTypes) {
    std::vector<DBusValue> values{
        std::string("smithos"), true, int32_t{42}, uint32_t{7},
        int64_t{-9}, uint64_t{99}, 3.5,
        std::vector<std::string>{"one", "two"}
    };

    ASSERT_EQ(values.size(), 8u);
    EXPECT_EQ(std::get<std::string>(values[0]), "smithos");
    EXPECT_TRUE(std::get<bool>(values[1]));
    EXPECT_EQ(std::get<int32_t>(values[2]), 42);
    EXPECT_EQ(std::get<uint32_t>(values[3]), 7u);
    EXPECT_EQ(std::get<int64_t>(values[4]), -9);
    EXPECT_EQ(std::get<uint64_t>(values[5]), 99u);
    EXPECT_DOUBLE_EQ(std::get<double>(values[6]), 3.5);
    EXPECT_EQ(std::get<std::vector<std::string>>(values[7]),
              (std::vector<std::string>{"one", "two"}));
}

TEST(DBusValueTest, TypedMethodHandlerReceivesTypedArguments) {
    DBusMethodInfo method{
        "SetBrightness", "i", "",
        {},
        [](const std::vector<DBusValue>& args)
            -> smithos::core::Result<std::vector<DBusValue>> {
            if (args.size() != 1 || !std::holds_alternative<int32_t>(args[0])) {
                return smithos::core::Result<std::vector<DBusValue>>(
                    smithos::core::SmithError(
                        smithos::core::ErrorCategory::InvalidArgument, 0,
                        "expected int32"));
            }
            return smithos::core::Result<std::vector<DBusValue>>(
                std::vector<DBusValue>{});
        }
    };

    ASSERT_TRUE(static_cast<bool>(method.typedHandler));
    auto result = method.typedHandler({DBusValue{int32_t{65}}});
    EXPECT_TRUE(result.ok());
    EXPECT_TRUE(result.value().empty());

    auto invalid = method.typedHandler({DBusValue{std::string("65")}});
    EXPECT_FALSE(invalid.ok());
}
