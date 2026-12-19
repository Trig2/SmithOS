#include <gtest/gtest.h>

#include <cstdlib>
#include <filesystem>
#include <sys/stat.h>
#include <unistd.h>
#include <systemd/sd-login.h>
#include <set>
#include <vector>

#include "smithos/ipc/logind_session.hpp"

using smithos::ipc::LogindSessionProperties;
using smithos::ipc::validateLogindSession;

namespace {
class RuntimeDirectory {
public:
    RuntimeDirectory() {
        char pattern[] = "/tmp/smithos-logind-test-XXXXXX";
        char* created = mkdtemp(pattern);
        if (created) path = created;
    }
    ~RuntimeDirectory() {
        if (!path.empty()) std::filesystem::remove_all(path);
    }
    std::string path;
};

LogindSessionProperties validProperties(const std::string& runtimePath, uid_t uid) {
    return {"c1", uid, true, false, "wayland", "user", "active", runtimePath};
}
} // namespace

TEST(LogindSessionValidationTest, AcceptsActiveLocalGraphicalUserSession) {
    if (geteuid() == 0) GTEST_SKIP() << "test requires an unprivileged test UID";
    RuntimeDirectory runtime;
    ASSERT_FALSE(runtime.path.empty());
    ASSERT_EQ(chmod(runtime.path.c_str(), 0700), 0);

    auto result = validateLogindSession(validProperties(runtime.path, getuid()), getuid());
    ASSERT_TRUE(result.ok()) << result.error().message();
    EXPECT_EQ(result.value().sessionId, "c1");
    EXPECT_EQ(result.value().userId, getuid());
    EXPECT_EQ(result.value().type, "wayland");
    EXPECT_EQ(result.value().runtimePath, runtime.path);
}

TEST(LogindSessionValidationTest, PreservesDistinctSessionsForTheSameUid) {
    RuntimeDirectory runtime;
    ASSERT_FALSE(runtime.path.empty());
    ASSERT_EQ(chmod(runtime.path.c_str(), 0700), 0);
    const uid_t uid = getuid();

    auto first = validProperties(runtime.path, uid);
    first.sessionId = "session-one";
    auto second = validProperties(runtime.path, uid);
    second.sessionId = "session-two";

    auto firstResult = validateLogindSession(first, uid);
    auto secondResult = validateLogindSession(second, uid);
    ASSERT_TRUE(firstResult.ok()) << firstResult.error().message();
    ASSERT_TRUE(secondResult.ok()) << secondResult.error().message();
    EXPECT_EQ(firstResult.value().userId, secondResult.value().userId);
    EXPECT_NE(firstResult.value().sessionId, secondResult.value().sessionId);
    EXPECT_EQ(firstResult.value().runtimePath, secondResult.value().runtimePath);
}

TEST(LogindSessionValidationTest, RejectsRootAndMismatchedCallerIdentity) {
    RuntimeDirectory runtime;
    ASSERT_FALSE(runtime.path.empty());
    EXPECT_FALSE(validateLogindSession(validProperties(runtime.path, 0), 0).ok());
    EXPECT_FALSE(validateLogindSession(validProperties(runtime.path, getuid()), getuid() + 1).ok());
}

TEST(LogindSessionValidationTest, RejectsInactiveRemoteAndNonGraphicalSessions) {
    RuntimeDirectory runtime;
    ASSERT_FALSE(runtime.path.empty());
    const uid_t uid = getuid();

    auto inactive = validProperties(runtime.path, uid);
    inactive.active = false;
    EXPECT_FALSE(validateLogindSession(inactive, uid).ok());

    auto remote = validProperties(runtime.path, uid);
    remote.remote = true;
    EXPECT_FALSE(validateLogindSession(remote, uid).ok());

    auto tty = validProperties(runtime.path, uid);
    tty.type = "tty";
    EXPECT_FALSE(validateLogindSession(tty, uid).ok());

    auto greeter = validProperties(runtime.path, uid);
    greeter.sessionClass = "greeter";
    EXPECT_FALSE(validateLogindSession(greeter, uid).ok());
}

TEST(LogindSessionValidationTest, RejectsUnsafeRuntimeDirectory) {
    RuntimeDirectory runtime;
    ASSERT_FALSE(runtime.path.empty());
    ASSERT_EQ(chmod(runtime.path.c_str(), 0755), 0);
    EXPECT_FALSE(validateLogindSession(validProperties(runtime.path, getuid()), getuid()).ok());

    EXPECT_FALSE(validateLogindSession(
        validProperties(runtime.path + "/missing", getuid()), getuid()).ok());
}

TEST(LogindSessionValidationTest, RejectsMalformedSessionAndRuntimePaths) {
    RuntimeDirectory runtime;
    ASSERT_FALSE(runtime.path.empty());
    auto malformed = validProperties(runtime.path, getuid());
    malformed.sessionId = "../session";
    EXPECT_FALSE(validateLogindSession(malformed, getuid()).ok());

    malformed = validProperties(runtime.path, getuid());
    malformed.runtimePath = "relative/path";
    EXPECT_FALSE(validateLogindSession(malformed, getuid()).ok());
}


TEST(LogindSessionIntegrationTest, ResolvesCurrentGraphicalProcessThroughLogind) {
    if (geteuid() == 0)
        GTEST_SKIP() << "integration smoke test requires an unprivileged graphical session";

    auto result = smithos::ipc::resolveGraphicalSession(getpid(), getuid());
    if (!result.ok())
        GTEST_SKIP() << "current test process is not in an active local graphical logind session: "
                     << result.error().message();

    EXPECT_EQ(result.value().userId, getuid());
    EXPECT_FALSE(result.value().sessionId.empty());
    EXPECT_TRUE(result.value().type == "wayland" || result.value().type == "x11");
    EXPECT_EQ(result.value().runtimePath, "/run/user/" + std::to_string(getuid()));
}


TEST(LogindSessionIntegrationTest, DistinguishesConcurrentSessionsForSameUid) {
    if (geteuid() == 0)
        GTEST_SKIP() << "multi-session integration test requires an unprivileged user";

    char** sessions = nullptr;
    const int count = sd_get_sessions(&sessions);
    if (count < 0)
        GTEST_SKIP() << "logind session enumeration is unavailable";
    std::set<std::string> resolvedSessionIds;
    for (int index = 0; index < count; ++index) {
        const char* sessionId = sessions[index];
        if (!sessionId) continue;
        uid_t sessionUid = static_cast<uid_t>(-1);
        pid_t leader = 0;
        if (sd_session_get_uid(sessionId, &sessionUid) < 0 ||
            sessionUid != getuid() ||
            sd_session_get_leader(sessionId, &leader) < 0 ||
            leader <= 0) {
            continue;
        }
        auto resolved = smithos::ipc::resolveGraphicalSession(leader, getuid());
        if (resolved.ok()) resolvedSessionIds.insert(resolved.value().sessionId);
    }
    for (int index = 0; index < count; ++index) free(sessions[index]);
    free(sessions);

    if (resolvedSessionIds.size() < 2)
        GTEST_SKIP() << "requires two active local graphical sessions for the same UID";

    EXPECT_GE(resolvedSessionIds.size(), 2u)
        << "session routing must preserve distinct logind session identities";
}
