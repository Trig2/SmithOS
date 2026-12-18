#include "smithos/core/logging.hpp"

#include <ctime>
#include <iostream>
#include <iomanip>
#include <sstream>

namespace smithos::core {

Logger& Logger::instance() {
    static Logger logger;
    return logger;
}

Logger::Logger() = default;

void Logger::setLevel(LogLevel level) {
    std::lock_guard<std::mutex> lock(mutex_);
    level_ = level;
}

LogLevel Logger::level() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return level_;
}

void Logger::setOutput(std::ostream* output) {
    std::lock_guard<std::mutex> lock(mutex_);
    output_ = output ? output : &std::clog;
}

std::ostream* Logger::output() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return output_;
}

std::string Logger::formatLevel(LogLevel level) const {
    switch (level) {
        case LogLevel::Trace: return "TRACE";
        case LogLevel::Debug: return "DEBUG";
        case LogLevel::Info: return "INFO";
        case LogLevel::Warn: return "WARN";
        case LogLevel::Error: return "ERROR";
        case LogLevel::Critical: return "CRITICAL";
    }
    return "UNKNOWN";
}

std::string Logger::formatTimestamp(Timestamp ts) const {
    const auto time = std::chrono::system_clock::to_time_t(ts);
    std::tm utcTime{};
#if defined(_WIN32)
    gmtime_s(&utcTime, &time);
#else
    gmtime_r(&time, &utcTime);
#endif
    std::ostringstream os;
    os << std::put_time(&utcTime, "%Y-%m-%dT%H:%M:%SZ");
    return os.str();
}

void Logger::log(LogLevel level, std::string component, std::string message) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (static_cast<int>(level) < static_cast<int>(level_)) {
        return;
    }

    std::ostream* destination = output_ ? output_ : &std::clog;
    *destination << "[" << formatTimestamp(std::chrono::system_clock::now())
                 << "] [" << formatLevel(level)
                 << "] [" << component << "] " << message << "\n";
    destination->flush();
}

void Logger::trace(std::string component, std::string message) {
    log(LogLevel::Trace, std::move(component), std::move(message));
}
void Logger::debug(std::string component, std::string message) {
    log(LogLevel::Debug, std::move(component), std::move(message));
}
void Logger::info(std::string component, std::string message) {
    log(LogLevel::Info, std::move(component), std::move(message));
}
void Logger::warn(std::string component, std::string message) {
    log(LogLevel::Warn, std::move(component), std::move(message));
}
void Logger::error(std::string component, std::string message) {
    log(LogLevel::Error, std::move(component), std::move(message));
}
void Logger::critical(std::string component, std::string message) {
    log(LogLevel::Critical, std::move(component), std::move(message));
}

}
