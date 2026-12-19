#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <thread>
#include <vector>

#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <dbus/dbus.h>

#include "smithos/ipc/dbus.hpp"

using smithos::ipc::DBusMethodInfo;
using smithos::ipc::DBusCallContext;
using smithos::ipc::DBusValue;
using smithos::ipc::DbusConnection;

TEST(DBusCallContextTest, BuildsPrincipalOnlyFromCompleteVerifiedIdentity) {
    DBusCallContext context;
    context.sender = ":1.42";
    context.userId = 1000;
    context.processId = 4242;
    context.hasUnixUser = true;
    context.hasUnixProcess = true;

    auto principal = context.verifiedPrincipal();
    ASSERT_TRUE(principal.ok());
    EXPECT_EQ(principal.value(),
        "dbus-sender::1.42|unix-process:4242|unix-user:1000");

    context.hasUnixProcess = false;
    EXPECT_FALSE(context.verifiedPrincipal().ok());
    context.hasUnixProcess = true;
    context.processId = 0;
    EXPECT_FALSE(context.verifiedPrincipal().ok());
    context.processId = 4242;
    context.sender = "org.smithos.Forged";
    EXPECT_FALSE(context.verifiedPrincipal().ok());
}


TEST(DBusProcessIdentityTest, CapturesKernelProcessStartTimeForExpectedUid) {
    auto startTime = smithos::ipc::getProcessStartTimeTicks(getpid(), geteuid());
    ASSERT_TRUE(startTime.ok()) << startTime.error().message();
    EXPECT_GT(startTime.value(), 0u);
}

TEST(DBusProcessIdentityTest, RejectsWrongUidAndInvalidPid) {
    auto wrongUid = smithos::ipc::getProcessStartTimeTicks(getpid(),
        static_cast<uid_t>(geteuid() == 65534 ? 65533 : 65534));
    EXPECT_FALSE(wrongUid.ok());

    auto invalidPid = smithos::ipc::getProcessStartTimeTicks(0, geteuid());
    EXPECT_FALSE(invalidPid.ok());
}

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

TEST(DBusValueTest, CanonicalizesArgumentsWithTypesAndUnambiguousBoundaries) {
    const std::vector<DBusValue> values{
        std::string("a:1"), true, int32_t{7}, uint32_t{7},
        int64_t{-7}, uint64_t{7}, 3.5,
        std::vector<std::string>{"a", "bc"}
    };
    const auto canonical = smithos::ipc::canonicalizeArguments(values);

    ASSERT_EQ(canonical.size(), values.size());
    EXPECT_EQ(canonical.at("arg0"), "s:3:a:1");
    EXPECT_EQ(canonical.at("arg1"), "b:1");
    EXPECT_EQ(canonical.at("arg2"), "i32:7");
    EXPECT_EQ(canonical.at("arg3"), "u32:7");
    EXPECT_EQ(canonical.at("arg4"), "i64:-7");
    EXPECT_EQ(canonical.at("arg5"), "u64:7");
    EXPECT_EQ(canonical.at("arg6"), "f64:400c000000000000");
    EXPECT_EQ(canonical.at("arg7"), "as:2:1:a2:bc");

    const auto changedType = smithos::ipc::canonicalizeArguments(
        {DBusValue{uint32_t{7}}});
    const auto changedValue = smithos::ipc::canonicalizeArguments(
        {DBusValue{int32_t{8}}});
    EXPECT_NE(canonical.at("arg2"), changedType.at("arg0"));
    EXPECT_NE(canonical.at("arg2"), changedValue.at("arg0"));

    const auto ambiguousA = smithos::ipc::canonicalizeArguments(
        {DBusValue{std::vector<std::string>{"ab", "c"}}});
    const auto ambiguousB = smithos::ipc::canonicalizeArguments(
        {DBusValue{std::vector<std::string>{"a", "bc"}}});
    EXPECT_NE(ambiguousA.at("arg0"), ambiguousB.at("arg0"));
}

TEST(DBusValueTest, CanonicalizesFloatingPointNegativeZeroSeparately) {
    const auto positiveZero = smithos::ipc::canonicalizeArguments({DBusValue{0.0}});
    const auto negativeZero = smithos::ipc::canonicalizeArguments({DBusValue{-0.0}});
    EXPECT_NE(positiveZero.at("arg0"), negativeZero.at("arg0"));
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

namespace {

class PrivateSessionBus {
public:
    bool start() {
        int output[2];
        if (pipe(output) != 0) return false;

        pid_ = fork();
        if (pid_ < 0) {
            close(output[0]);
            close(output[1]);
            return false;
        }
        if (pid_ == 0) {
            close(output[0]);
            dup2(output[1], STDOUT_FILENO);
            close(output[1]);
            execlp("dbus-daemon", "dbus-daemon", "--session", "--nofork",
                   "--print-address=1", static_cast<char*>(nullptr));
            _exit(127);
        }

        close(output[1]);
        FILE* stream = fdopen(output[0], "r");
        if (!stream) {
            close(output[0]);
            stop();
            return false;
        }

        char* line = nullptr;
        size_t capacity = 0;
        const ssize_t length = getline(&line, &capacity, stream);
        fclose(stream);
        if (length <= 0) {
            free(line);
            stop();
            return false;
        }

        std::string address(line, static_cast<size_t>(length));
        free(line);
        while (!address.empty() && (address.back() == '\n' || address.back() == '\r'))
            address.pop_back();
        if (address.empty() || setenv("DBUS_SESSION_BUS_ADDRESS", address.c_str(), 1) != 0) {
            stop();
            return false;
        }
        return true;
    }

    void stop() {
        if (pid_ > 0) {
            kill(pid_, SIGTERM);
            int status = 0;
            waitpid(pid_, &status, 0);
            pid_ = -1;
        }
    }

    ~PrivateSessionBus() { stop(); }

private:
    pid_t pid_ = -1;
};

} // namespace

TEST(DBusTransportTest, RoundTripsTypedAndLegacyCallsAndPropagatesErrors) {
    ASSERT_TRUE(dbus_threads_init_default());

    PrivateSessionBus bus;
    ASSERT_TRUE(bus.start()) << "could not start a private dbus-daemon session bus";

    DbusConnection server;
    DbusConnection client;
    ASSERT_TRUE(server.connect(false).ok());
    ASSERT_TRUE(client.connect(false).ok());
    ASSERT_TRUE(server.requestName("org.smithos.TestTransport").ok());
    std::atomic<int> authorizationCalls{0};
    std::atomic<bool> authorizationSawExactArguments{false};
    std::atomic<bool> authorizationSawVerifiedIdentity{false};
    server.setAuthorizationHandler([&authorizationCalls, &authorizationSawExactArguments,
                                    &authorizationSawVerifiedIdentity](
        const DBusCallContext& context, const std::string&, const std::string& member,
        const std::vector<DBusValue>& arguments)
            -> smithos::core::Result<void> {
        ++authorizationCalls;
        if (context.hasUnixUser && context.hasUnixProcess &&
            context.userId == static_cast<uint32_t>(getuid()) &&
            context.processId == static_cast<uint32_t>(getpid()) &&
            !context.sender.empty()) {
            authorizationSawVerifiedIdentity.store(true);
        }
        if (member == "EchoInt" && arguments.size() == 1 &&
            std::holds_alternative<int32_t>(arguments[0]) &&
            std::get<int32_t>(arguments[0]) == 123) {
            authorizationSawExactArguments.store(true);
        }
        if (member == "DeniedEcho") {
            return smithos::core::Result<void>(smithos::core::SmithError(
                smithos::core::ErrorCategory::Permission, 0, "denied by test policy"));
        }
        return smithos::core::Result<void>(smithos::core::SmithError::Ok());
    });

    std::atomic<int> typedCalls{0};
    std::vector<DBusMethodInfo> methods;

    methods.push_back(DBusMethodInfo{
        "EchoInt", "i", "i", {},
        [&typedCalls](const std::vector<DBusValue>& args)
            -> smithos::core::Result<std::vector<DBusValue>> {
            ++typedCalls;
            if (args.size() != 1 || !std::holds_alternative<int32_t>(args[0]))
                return smithos::core::Result<std::vector<DBusValue>>(
                    smithos::core::SmithError(smithos::core::ErrorCategory::InvalidArgument,
                                               0, "expected int32"));
            return smithos::core::Result<std::vector<DBusValue>>(
                std::vector<DBusValue>{std::get<int32_t>(args[0])});
        }});

    methods.push_back(DBusMethodInfo{
        "EchoArray", "as", "as", {},
        [](const std::vector<DBusValue>& args)
            -> smithos::core::Result<std::vector<DBusValue>> {
            if (args.size() != 1 ||
                !std::holds_alternative<std::vector<std::string>>(args[0]))
                return smithos::core::Result<std::vector<DBusValue>>(
                    smithos::core::SmithError(smithos::core::ErrorCategory::InvalidArgument,
                                               0, "expected string array"));
            return smithos::core::Result<std::vector<DBusValue>>(
                std::vector<DBusValue>{std::get<std::vector<std::string>>(args[0])});
        }});

    methods.push_back(DBusMethodInfo{
        "CallerIdentity", "", "suu", {}, {},
        [](const DBusCallContext& context, const std::vector<DBusValue>&)
            -> smithos::core::Result<std::vector<DBusValue>> {
            if (!context.hasUnixUser || !context.hasUnixProcess || context.sender.empty())
                return smithos::core::Result<std::vector<DBusValue>>(
                    smithos::core::SmithError(smithos::core::ErrorCategory::Ipc,
                                               0, "authenticated caller identity unavailable"));
            return smithos::core::Result<std::vector<DBusValue>>(
                std::vector<DBusValue>{context.sender, context.userId, context.processId});
        }});

    methods.push_back(DBusMethodInfo{
        "LegacyEcho", "s", "s",
        [](const std::vector<std::string>& args)
            -> smithos::core::Result<std::vector<std::string>> {
            if (args.size() != 1)
                return smithos::core::Result<std::vector<std::string>>(
                    smithos::core::SmithError(smithos::core::ErrorCategory::InvalidArgument,
                                               0, "expected one string"));
            return smithos::core::Result<std::vector<std::string>>(
                std::vector<std::string>{args[0]});
        }, {}});

    methods.push_back(DBusMethodInfo{
        "Fail", "", "",
        [](const std::vector<std::string>&)
            -> smithos::core::Result<std::vector<std::string>> {
            return smithos::core::Result<std::vector<std::string>>(
                smithos::core::SmithError(smithos::core::ErrorCategory::InvalidArgument,
                                           0, "deliberate handler failure"));
        }, {}});

    std::atomic<int> deniedHandlerCalls{0};
    methods.push_back(DBusMethodInfo{
        "DeniedEcho", "", "",
        [&deniedHandlerCalls](const std::vector<std::string>&)
            -> smithos::core::Result<std::vector<std::string>> {
            ++deniedHandlerCalls;
            return smithos::core::Result<std::vector<std::string>>(
                std::vector<std::string>{});
        }, {}});

    EXPECT_FALSE(server.registerObject("not-an-object-path", "org.smithos.Test",
                                         methods, {}).ok());
    EXPECT_FALSE(server.registerObject("/org/smithos/Invalid", "invalid-interface",
                                         methods, {}).ok());

    std::vector<DBusMethodInfo> invalidMethods{
        DBusMethodInfo{"invalid-method", "", "", {},
            [](const std::vector<DBusValue>&)
                -> smithos::core::Result<std::vector<DBusValue>> {
                return smithos::core::Result<std::vector<DBusValue>>(
                    std::vector<DBusValue>{});
            }}
    };
    EXPECT_FALSE(server.registerObject("/org/smithos/Invalid", "org.smithos.Test",
                                         invalidMethods, {}).ok());

    std::vector<smithos::ipc::DBusSignalInfo> invalidSignals{
        smithos::ipc::DBusSignalInfo{"invalid-signal", ""}
    };
    EXPECT_FALSE(server.registerObject("/org/smithos/Invalid", "org.smithos.Test",
                                         {}, invalidSignals).ok());

    const std::vector<smithos::ipc::DBusSignalInfo> registeredSignals{
        {"TestSignal", "s"}
    };
    ASSERT_TRUE(server.registerObject("/org/smithos/Test", "org.smithos.Test",
                                      methods, registeredSignals).ok());
    EXPECT_FALSE(server.emitSignal("org.smithos.Test", "UnregisteredSignal",
                                   "/org/smithos/Test").ok());
    EXPECT_FALSE(server.emitSignal("org.smithos.Test", "TestSignal",
                                   "/org/smithos/Test").ok());
    EXPECT_FALSE(server.emitSignal("org.smithos.Test", "TestSignal",
        "/org/smithos/Test", std::vector<DBusValue>{int32_t{7}}).ok());
    EXPECT_TRUE(server.emitSignal("org.smithos.Test", "TestSignal",
        "/org/smithos/Test", std::vector<DBusValue>{std::string("payload")}).ok());

    std::atomic<bool> dispatch{true};
    std::thread dispatcher([&] {
        while (dispatch.load())
            server.processEvents(20);
    });

    const std::string destination = "org.smithos.TestTransport";
    const std::string path = "/org/smithos/Test";
    const std::string interface = "org.smithos.Test";

    std::vector<DBusValue> typedReply;
    auto intResult = client.callMethod(destination, path, interface, "EchoInt",
                                       std::vector<DBusValue>{int32_t{123}}, typedReply);
    ASSERT_TRUE(intResult.ok()) << "EchoInt D-Bus call failed: "
                                << intResult.error().message();
    EXPECT_EQ(typedReply.size(), 1u);
    if (typedReply.size() == 1) {
        EXPECT_EQ(std::get<int32_t>(typedReply[0]), 123);
    }
    EXPECT_TRUE(authorizationSawExactArguments.load())
        << "authorization middleware must receive the decoded method arguments";
    EXPECT_TRUE(authorizationSawVerifiedIdentity.load())
        << "authorization middleware must receive daemon-verified sender UID and PID";

    typedReply.clear();
    const std::vector<std::string> expectedArray{"alpha", "beta"};
    auto arrayResult = client.callMethod(
        destination, path, interface, "EchoArray",
        std::vector<DBusValue>{expectedArray}, typedReply);
    EXPECT_TRUE(arrayResult.ok());
    EXPECT_EQ(typedReply.size(), 1u);
    if (typedReply.size() == 1) {
        EXPECT_EQ(std::get<std::vector<std::string>>(typedReply[0]), expectedArray);
    }

    std::vector<std::string> legacyReply;
    auto legacyResult = client.callMethod(destination, path, interface, "LegacyEcho",
                                          std::vector<std::string>{"legacy-value"},
                                          legacyReply);
    EXPECT_TRUE(legacyResult.ok());
    EXPECT_EQ(legacyReply, (std::vector<std::string>{"legacy-value"}));

    const int callsBeforeInvalidSignature = typedCalls.load();
    typedReply.clear();
    auto invalidSignature = client.callMethod(
        destination, path, interface, "EchoInt",
        std::vector<DBusValue>{std::string("not-an-integer")}, typedReply);
    EXPECT_FALSE(invalidSignature.ok());
    EXPECT_EQ(typedCalls.load(), callsBeforeInvalidSignature);

    typedReply.clear();
    auto identityResult = client.callMethod(destination, path, interface, "CallerIdentity",
                                            std::vector<DBusValue>{}, typedReply);
    ASSERT_TRUE(identityResult.ok()) << identityResult.error().message();
    ASSERT_EQ(typedReply.size(), 3u);
    EXPECT_FALSE(std::get<std::string>(typedReply[0]).empty());
    EXPECT_EQ(std::get<uint32_t>(typedReply[1]), static_cast<uint32_t>(getuid()));
    EXPECT_EQ(std::get<uint32_t>(typedReply[2]), static_cast<uint32_t>(getpid()));

    DBusError receiverError;
    dbus_error_init(&receiverError);
    DBusConnection* receiverA = dbus_bus_get_private(DBUS_BUS_SESSION, &receiverError);
    ASSERT_NE(receiverA, nullptr);
    ASSERT_FALSE(dbus_error_is_set(&receiverError));
    DBusConnection* receiverB = dbus_bus_get_private(DBUS_BUS_SESSION, &receiverError);
    ASSERT_NE(receiverB, nullptr);
    ASSERT_FALSE(dbus_error_is_set(&receiverError));
    const char* receiverAName = dbus_bus_get_unique_name(receiverA);
    const char* receiverBName = dbus_bus_get_unique_name(receiverB);
    ASSERT_NE(receiverAName, nullptr);
    ASSERT_NE(receiverBName, nullptr);
    const std::string receiverADestination(receiverAName);
    const std::string receiverBDestination(receiverBName);
    const char* matchRule =
        "type='signal',interface='org.smithos.Test',member='TestSignal',path='/org/smithos/Test'";
    dbus_bus_add_match(receiverA, matchRule, &receiverError);
    ASSERT_FALSE(dbus_error_is_set(&receiverError));
    dbus_bus_add_match(receiverB, matchRule, &receiverError);
    ASSERT_FALSE(dbus_error_is_set(&receiverError));
    dbus_connection_flush(receiverA);
    dbus_connection_flush(receiverB);

    // Private connections can have unrelated bus-control traffic queued while
    // AddMatch is being acknowledged. Drain it before asserting signal routing.
    const auto drainMessages = [](DBusConnection* connection) {
        while (DBusMessage* message = dbus_connection_pop_message(connection))
            dbus_message_unref(message);
    };
    ASSERT_TRUE(dbus_connection_read_write(receiverA, 0));
    ASSERT_TRUE(dbus_connection_read_write(receiverB, 0));
    drainMessages(receiverA);
    drainMessages(receiverB);

    ASSERT_TRUE(server.emitSignalTo(receiverADestination, interface, "TestSignal", path,
        std::vector<DBusValue>{std::string("private-payload")}).ok());

    const auto waitForTestSignal = [&](DBusConnection* connection, int timeoutMs) {
        const auto deadline = std::chrono::steady_clock::now() +
            std::chrono::milliseconds(timeoutMs);
        do {
            const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now()).count();
            if (!dbus_connection_read_write(connection,
                    static_cast<int>(std::max<int64_t>(0, remaining))))
                break;
            while (DBusMessage* message = dbus_connection_pop_message(connection)) {
                if (dbus_message_is_signal(message, interface.c_str(), "TestSignal"))
                    return message;
                dbus_message_unref(message);
            }
        } while (std::chrono::steady_clock::now() < deadline);
        return static_cast<DBusMessage*>(nullptr);
    };

    DBusMessage* privateSignal = waitForTestSignal(receiverA, 1000);
    ASSERT_NE(privateSignal, nullptr);
    DBusMessageIter privateArgs;
    ASSERT_TRUE(dbus_message_iter_init(privateSignal, &privateArgs));
    const char* privatePayload = nullptr;
    dbus_message_iter_get_basic(&privateArgs, &privatePayload);
    EXPECT_STREQ(privatePayload, "private-payload");
    dbus_message_unref(privateSignal);

    DBusMessage* leakedSignal = waitForTestSignal(receiverB, 100);
    EXPECT_EQ(leakedSignal, nullptr);
    if (leakedSignal) dbus_message_unref(leakedSignal);
    EXPECT_FALSE(server.emitSignalTo("org.smithos.TestTransport", interface, "TestSignal", path,
        std::vector<DBusValue>{std::string("must-not-broadcast")}).ok());

    dbus_bus_remove_match(receiverA, matchRule, &receiverError);
    dbus_bus_remove_match(receiverB, matchRule, &receiverError);
    dbus_connection_close(receiverA);
    dbus_connection_unref(receiverA);
    dbus_connection_close(receiverB);
    dbus_connection_unref(receiverB);
    if (dbus_error_is_set(&receiverError)) dbus_error_free(&receiverError);

    typedReply.clear();
    auto deniedCall = client.callMethod(destination, path, interface, "DeniedEcho",
                                        std::vector<DBusValue>{}, typedReply);
    EXPECT_FALSE(deniedCall.ok());
    EXPECT_NE(deniedCall.error().message().find("denied by test policy"), std::string::npos);
    EXPECT_EQ(deniedHandlerCalls.load(), 0);
    EXPECT_GT(authorizationCalls.load(), 0);

    typedReply.clear();
    auto handlerError = client.callMethod(destination, path, interface, "Fail",
                                         std::vector<DBusValue>{}, typedReply);
    EXPECT_FALSE(handlerError.ok());
    EXPECT_NE(handlerError.error().message().find("deliberate handler failure"),
              std::string::npos);

    dispatch.store(false);
    dispatcher.join();
    client.disconnect();
    server.disconnect();
}
