#include <gtest/gtest.h>
#include <smithos/core/logging.hpp>
#include <sstream>

using namespace smithos::core;

TEST(LoggingTest, DefaultLevelIsInfo) {
    Logger& log = Logger::instance();
    EXPECT_EQ(log.level(), LogLevel::Info);
}

TEST(LoggingTest, SetAndGetLevel) {
    Logger& log = Logger::instance();
    log.setLevel(LogLevel::Debug);
    EXPECT_EQ(log.level(), LogLevel::Debug);
    log.setLevel(LogLevel::Error);
    EXPECT_EQ(log.level(), LogLevel::Error);
}

TEST(LoggingTest, LogDoesNotCrash) {
    Logger& log = Logger::instance();
    std::ostringstream oss;
    auto* originalOutput = log.output();
    LogLevel originalLevel = log.level();
    log.setOutput(&oss);
    log.setLevel(LogLevel::Trace);

    log.trace("test", "trace message");
    log.debug("test", "debug message");
    log.info("test", "info message");
    log.warn("test", "warn message");
    log.error("test", "error message");
    log.critical("test", "critical message");

    std::string out = oss.str();
    EXPECT_NE(out.find("test"), std::string::npos);
    EXPECT_NE(out.find("info message"), std::string::npos);
    EXPECT_NE(out.find("ERROR"), std::string::npos);
    EXPECT_NE(out.find("CRITICAL"), std::string::npos);
    log.setOutput(originalOutput);
    log.setLevel(originalLevel);
}

TEST(LoggingTest, MacrosWork) {
    std::ostringstream oss;
    Logger& log = Logger::instance();
    auto* originalOutput = log.output();
    LogLevel originalLevel = log.level();
    log.setOutput(&oss);
    log.setLevel(LogLevel::Trace);

    SMITHOS_INFO("macro_test", "hello macro");
    SMITHOS_ERROR("macro_test", "macro error");

    std::string out = oss.str();
    EXPECT_NE(out.find("hello macro"), std::string::npos);
    EXPECT_NE(out.find("macro error"), std::string::npos);
    log.setOutput(originalOutput);
    log.setLevel(originalLevel);
}
