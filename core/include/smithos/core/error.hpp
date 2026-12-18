#pragma once

#include <string>
#include <optional>

#include "smithos/core/types.hpp"

namespace smithos::core {

class SmithError {
public:
    SmithError() = default;
    SmithError(ErrorCategory category, int code, std::string message)
        : category_(category), code_(code), message_(std::move(message)) {}

    static SmithError Ok() { return SmithError{}; }

    static SmithError fromErrno(int errnum);

    ErrorCategory category() const { return category_; }
    int code() const { return code_; }
    const std::string& message() const { return message_; }
    bool ok() const { return category_ == ErrorCategory::Unknown && code_ == 0 && message_.empty(); }
    explicit operator bool() const { return !ok(); }

private:
    ErrorCategory category_ = ErrorCategory::Unknown;
    int code_ = 0;
    std::string message_;
};

template <typename T>
class Result {
public:
    Result() = default;

    Result(T value) : value_(std::move(value)), ok_(true) {}
    Result(SmithError error) : error_(std::move(error)), ok_(false) {}

    Result(const Result&) = default;
    Result(Result&&) = default;
    Result& operator=(const Result&) = default;
    Result& operator=(Result&&) = default;

    bool ok() const { return ok_; }
    explicit operator bool() const { return ok_; }

    const T& value() const { return value_.value(); }
    T& value() { return value_.value(); }

    const SmithError& error() const { return error_.value(); }
    SmithError& error() { return error_.value(); }

    T valueOr(T defaultValue) const {
        if (ok_) return value_.value();
        return defaultValue;
    }

private:
    std::optional<T> value_;
    std::optional<SmithError> error_;
    bool ok_ = false;
};

template <>
class Result<void> {
public:
    Result() : ok_(true) {}
    explicit Result(SmithError error) : error_(std::move(error)), ok_(error_.value().ok()) {}

    Result(const Result&) = default;
    Result(Result&&) = default;
    Result& operator=(const Result&) = default;
    Result& operator=(Result&&) = default;

    bool ok() const { return ok_; }
    explicit operator bool() const { return ok_; }

    const SmithError& error() const { return error_.value(); }
    SmithError& error() { return error_.value(); }

private:
    std::optional<SmithError> error_;
    bool ok_ = false;
};

}
