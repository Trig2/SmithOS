#pragma once

#include <string>
#include <memory>
#include <mutex>
#include <ostream>
#include <iostream>
#include <chrono>

#include "smithos/core/types.hpp"

namespace smithos::core {

enum class LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
    Critical
};

struct LogRecord {
    LogLevel level;
    Timestamp timestamp;
    std::string component;
    std::string message;
};

class Logger {
public:
    static Logger& instance();

    void setLevel(LogLevel level);
    LogLevel level() const;

    void setOutput(std::ostream* output);
    std::ostream* output() const;

    void log(LogLevel level, std::string component, std::string message);

    void trace(std::string component, std::string message);
    void debug(std::string component, std::string message);
    void info(std::string component, std::string message);
    void warn(std::string component, std::string message);
    void error(std::string component, std::string message);
    void critical(std::string component, std::string message);

private:
    Logger();
    ~Logger() = default;

    std::string formatLevel(LogLevel level) const;
    std::string formatTimestamp(Timestamp ts) const;

    LogLevel level_ = LogLevel::Info;
    std::ostream* output_ = &std::cout;
    mutable std::mutex mutex_;
};

}

#define SMITHOS_TRACE(component, message) \
    smithos::core::Logger::instance().trace(component, message)
#define SMITHOS_DEBUG(component, message) \
    smithos::core::Logger::instance().debug(component, message)
#define SMITHOS_INFO(component, message) \
    smithos::core::Logger::instance().info(component, message)
#define SMITHOS_WARN(component, message) \
    smithos::core::Logger::instance().warn(component, message)
#define SMITHOS_ERROR(component, message) \
    smithos::core::Logger::instance().error(component, message)
#define SMITHOS_CRITICAL(component, message) \
    smithos::core::Logger::instance().critical(component, message)
