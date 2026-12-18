#include <gtest/gtest.h>
#include <smithos/core/error.hpp>

using namespace smithos::core;

TEST(ErrorTest, OkIsEmpty) {
    SmithError err = SmithError::Ok();
    EXPECT_TRUE(err.ok());
    EXPECT_EQ(err.category(), ErrorCategory::Unknown);
    EXPECT_EQ(err.code(), 0);
    EXPECT_TRUE(err.message().empty());
}

TEST(ErrorTest, FromErrnoEnOent) {
    SmithError err = SmithError::fromErrno(ENOENT);
    EXPECT_FALSE(err.ok());
    EXPECT_EQ(err.category(), ErrorCategory::NotFound);
    EXPECT_EQ(err.code(), ENOENT);
    EXPECT_FALSE(err.message().empty());
}

TEST(ErrorTest, FromErrnoEacces) {
    SmithError err = SmithError::fromErrno(EACCES);
    EXPECT_FALSE(err.ok());
    EXPECT_EQ(err.category(), ErrorCategory::Permission);
}

TEST(ResultTest, ValueResultOk) {
    Result<int> r(42);
    EXPECT_TRUE(r.ok());
    EXPECT_EQ(r.value(), 42);
}

TEST(ResultTest, ErrorResultNotOk) {
    Result<int> r(SmithError(ErrorCategory::NotFound, 404, "missing"));
    EXPECT_FALSE(r.ok());
    EXPECT_EQ(r.error().category(), ErrorCategory::NotFound);
    EXPECT_EQ(r.error().code(), 404);
}

TEST(ResultTest, ValueOr) {
    Result<int> r(SmithError(ErrorCategory::Unknown, 0, "err"));
    EXPECT_EQ(r.valueOr(7), 7);
}

TEST(ResultTest, ValueOrOkReturnsValue) {
    Result<int> r(9);
    EXPECT_EQ(r.valueOr(7), 9);
}
