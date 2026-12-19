#include <gtest/gtest.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <fcntl.h>
#include <sys/un.h>
#include <sys/time.h>
#include <string>
#include <sys/socket.h>
#include <sys/wait.h>
#include <thread>
#include <sys/stat.h>
#include <unistd.h>
#include <pthread.h>
#include <signal.h>

#include "smithos/ipc/session_broker_protocol.hpp"
#include "smithos/ipc/session_broker_server.hpp"
#include "smithos/ipc/session_broker_listener.hpp"

using namespace smithos::ipc::session_broker;

TEST(SessionBrokerServerTest, AuthenticatesPeerAndLaunchesAbsoluteExecutable) {
    if (geteuid() == 0) GTEST_SKIP() << "broker must be tested as an unprivileged user";

    int sockets[2];
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets), 0);
    smithos::core::Result<void> serverResult;
    std::thread server([&] {
        serverResult = handleLaunchConnection(sockets[1], getuid());
        close(sockets[1]);
    });

    auto packet = encodeLaunchRequest({101, "/usr/bin/true", {}});
    ASSERT_TRUE(packet.ok());
    ASSERT_TRUE(sendPacket(sockets[0], packet.value()).ok());
    auto responsePacket = receivePacket(sockets[0]);
    ASSERT_TRUE(responsePacket.ok());
    auto response = decodeLaunchResponse(responsePacket.value());
    ASSERT_TRUE(response.ok());
    EXPECT_EQ(response.value().requestId, 101u);
    EXPECT_EQ(response.value().errorCode, 0);
    EXPECT_GT(response.value().processId, 0);

    server.join();
    EXPECT_TRUE(serverResult.ok());
    int status = 0;
    EXPECT_EQ(waitpid(response.value().processId, &status, 0), response.value().processId);
    EXPECT_TRUE(WIFEXITED(status));
    EXPECT_EQ(WEXITSTATUS(status), 0);
    close(sockets[0]);
}

TEST(SessionBrokerServerTest, LaunchesWithBrokerRealAndEffectiveIdentity) {
    if (geteuid() == 0) GTEST_SKIP() << "broker must be tested as an unprivileged user";

    int sockets[2];
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets), 0);
    smithos::core::Result<void> serverResult;
    int signalMaskSetupResult = 0;
    int signalDispositionSetupResult = 0;
    std::thread server([&] {
        // Model the real broker main thread, which blocks these signals and
        // consumes them through signalfd. Spawned applications must not inherit
        // this broker-management mask.
        sigset_t brokerSignalMask;
        sigemptyset(&brokerSignalMask);
        sigaddset(&brokerSignalMask, SIGINT);
        sigaddset(&brokerSignalMask, SIGTERM);
        signalMaskSetupResult = pthread_sigmask(SIG_BLOCK, &brokerSignalMask, nullptr);
        struct sigaction ignoredAction{};
        ignoredAction.sa_handler = SIG_IGN;
        sigemptyset(&ignoredAction.sa_mask);
        struct sigaction previousIntAction{};
        struct sigaction previousTermAction{};
        const int intActionResult = sigaction(SIGINT, &ignoredAction, &previousIntAction);
        const int termActionResult = sigaction(SIGTERM, &ignoredAction, &previousTermAction);
        signalDispositionSetupResult = (intActionResult == 0 && termActionResult == 0) ? 0 : errno;
        const mode_t previousUmask = umask(0077);
        serverResult = handleLaunchConnection(sockets[1], getuid());
        umask(previousUmask);
        if (intActionResult == 0) sigaction(SIGINT, &previousIntAction, nullptr);
        if (termActionResult == 0) sigaction(SIGTERM, &previousTermAction, nullptr);
        close(sockets[1]);
    });

    auto packet = encodeLaunchRequest({105, "/usr/bin/sleep", {"1"}});
    ASSERT_TRUE(packet.ok());
    ASSERT_TRUE(sendPacket(sockets[0], packet.value()).ok());
    auto responsePacket = receivePacket(sockets[0]);
    ASSERT_TRUE(responsePacket.ok());
    auto response = decodeLaunchResponse(responsePacket.value());
    ASSERT_TRUE(response.ok());
    ASSERT_EQ(response.value().errorCode, 0);
    ASSERT_GT(response.value().processId, 0);

    server.join();
    EXPECT_TRUE(serverResult.ok());
    EXPECT_EQ(signalMaskSetupResult, 0);
    EXPECT_EQ(signalDispositionSetupResult, 0);

    std::ifstream statusFile("/proc/" + std::to_string(response.value().processId) + "/status");
    ASSERT_TRUE(statusFile.good());
    std::string line;
    bool foundUid = false;
    bool foundGid = false;
    bool foundSignalMask = false;
    bool foundSignalDefaults = false;
    bool foundUmask = false;
    while (std::getline(statusFile, line)) {
        if (line.rfind("Uid:", 0) == 0) {
            std::istringstream values(line.substr(4));
            unsigned long real = 0, effective = 0;
            ASSERT_TRUE(static_cast<bool>(values >> real >> effective));
            EXPECT_EQ(real, static_cast<unsigned long>(getuid()));
            EXPECT_EQ(effective, static_cast<unsigned long>(geteuid()));
            foundUid = true;
        } else if (line.rfind("Gid:", 0) == 0) {
            std::istringstream values(line.substr(4));
            unsigned long real = 0, effective = 0;
            ASSERT_TRUE(static_cast<bool>(values >> real >> effective));
            EXPECT_EQ(real, static_cast<unsigned long>(getgid()));
            EXPECT_EQ(effective, static_cast<unsigned long>(getegid()));
            foundGid = true;
        } else if (line.rfind("SigBlk:", 0) == 0) {
            std::istringstream values(line.substr(7));
            unsigned long long blockedSignals = 0;
            ASSERT_TRUE(static_cast<bool>(values >> std::hex >> blockedSignals));
            EXPECT_EQ(blockedSignals, 0u)
                << "desktop applications must not inherit broker-blocked signals";
            foundSignalMask = true;
        } else if (line.rfind("SigIgn:", 0) == 0) {
            std::istringstream values(line.substr(7));
            unsigned long long ignoredSignals = 0;
            ASSERT_TRUE(static_cast<bool>(values >> std::hex >> ignoredSignals));
            EXPECT_EQ(ignoredSignals & (1ULL << (SIGINT - 1)), 0u)
                << "desktop applications must not inherit an ignored SIGINT disposition";
            EXPECT_EQ(ignoredSignals & (1ULL << (SIGTERM - 1)), 0u)
                << "desktop applications must not inherit an ignored SIGTERM disposition";
            foundSignalDefaults = true;
        } else if (line.rfind("Umask:", 0) == 0) {
            std::istringstream values(line.substr(6));
            unsigned int childUmask = 0;
            ASSERT_TRUE(static_cast<bool>(values >> std::oct >> childUmask));
            EXPECT_EQ(childUmask, 0077u)
                << "desktop applications must inherit the broker's restrictive umask";
            foundUmask = true;
        }
    }
    EXPECT_TRUE(foundUid);
    EXPECT_TRUE(foundGid);
    EXPECT_TRUE(foundSignalMask);
    EXPECT_TRUE(foundSignalDefaults);
    EXPECT_TRUE(foundUmask);

    char workingDirectory[4096]{};
    const std::string childCwdPath =
        "/proc/" + std::to_string(response.value().processId) + "/cwd";
    const ssize_t cwdLength = readlink(childCwdPath.c_str(), workingDirectory,
                                       sizeof(workingDirectory) - 1);
    ASSERT_GT(cwdLength, 0);
    workingDirectory[cwdLength] = '\\0';
    EXPECT_STREQ(workingDirectory, "/");

    int status = 0;
    EXPECT_EQ(waitpid(response.value().processId, &status, 0), response.value().processId);
    EXPECT_TRUE(WIFEXITED(status));
    EXPECT_EQ(WEXITSTATUS(status), 0);
    close(sockets[0]);
}

TEST(SessionBrokerServerTest, DoesNotForwardUnapprovedEnvironmentVariables) {
    if (geteuid() == 0) GTEST_SKIP() << "broker must be tested as an unprivileged user";

    ASSERT_EQ(setenv("SMITHOS_TEST_SECRET", "must-not-leak", 1), 0);
    int sockets[2];
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets), 0);
    smithos::core::Result<void> serverResult;
    std::thread server([&] {
        serverResult = handleLaunchConnection(sockets[1], getuid());
        close(sockets[1]);
    });

    auto packet = encodeLaunchRequest({102, "/usr/bin/printenv", {"SMITHOS_TEST_SECRET"}});
    ASSERT_TRUE(packet.ok());
    ASSERT_TRUE(sendPacket(sockets[0], packet.value()).ok());
    auto responsePacket = receivePacket(sockets[0]);
    ASSERT_TRUE(responsePacket.ok());
    auto response = decodeLaunchResponse(responsePacket.value());
    ASSERT_TRUE(response.ok());
    EXPECT_EQ(response.value().errorCode, 0);

    server.join();
    EXPECT_TRUE(serverResult.ok());
    int status = 0;
    ASSERT_EQ(waitpid(response.value().processId, &status, 0), response.value().processId);
    EXPECT_TRUE(WIFEXITED(status));
    EXPECT_EQ(WEXITSTATUS(status), 1);
    close(sockets[0]);
    ASSERT_EQ(unsetenv("SMITHOS_TEST_SECRET"), 0);
}

TEST(SessionBrokerServerTest, DoesNotInheritBrokerFileDescriptors) {
    if (geteuid() == 0) GTEST_SKIP() << "broker must be tested as an unprivileged user";

    char path[] = "/tmp/smithos-inherited-fd-XXXXXX";
    const int inheritedFd = mkstemp(path);
    ASSERT_GE(inheritedFd, 0);
    unlink(path);
    const int descriptorFlags = fcntl(inheritedFd, F_GETFD);
    ASSERT_GE(descriptorFlags, 0);
    ASSERT_EQ(fcntl(inheritedFd, F_SETFD, descriptorFlags & ~FD_CLOEXEC), 0);

    int sockets[2];
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets), 0);
    smithos::core::Result<void> serverResult;
    std::thread server([&] {
        serverResult = handleLaunchConnection(sockets[1], getuid());
        close(sockets[1]);
    });

    const std::string fdPath = "/proc/self/fd/" + std::to_string(inheritedFd);
    auto packet = encodeLaunchRequest({103, "/usr/bin/test", {"!", "-e", fdPath}});
    ASSERT_TRUE(packet.ok());
    ASSERT_TRUE(sendPacket(sockets[0], packet.value()).ok());
    auto responsePacket = receivePacket(sockets[0]);
    ASSERT_TRUE(responsePacket.ok());
    auto response = decodeLaunchResponse(responsePacket.value());
    ASSERT_TRUE(response.ok());
    EXPECT_EQ(response.value().errorCode, 0);

    server.join();
    EXPECT_TRUE(serverResult.ok());
    int status = 0;
    EXPECT_EQ(waitpid(response.value().processId, &status, 0), response.value().processId);
    EXPECT_TRUE(WIFEXITED(status));
    EXPECT_EQ(WEXITSTATUS(status), 0);
    close(sockets[0]);
    close(inheritedFd);
}

TEST(SessionBrokerServerTest, RejectsUntrustedPeerBeforeReadingRequest) {
    if (geteuid() == 0) GTEST_SKIP() << "broker must be tested as an unprivileged user";

    int sockets[2];
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets), 0);
    auto result = handleLaunchConnection(sockets[1], static_cast<uid_t>(getuid() + 1));
    EXPECT_FALSE(result.ok());
    close(sockets[0]);
    close(sockets[1]);
}

TEST(SessionBrokerServerTest, RefusesToRunWithRootEffectiveIdentity) {
    if (geteuid() != 0) GTEST_SKIP() << "requires root effective identity";
    int sockets[2];
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets), 0);
    auto result = handleLaunchConnection(sockets[1], getuid());
    EXPECT_FALSE(result.ok());
    EXPECT_EQ(result.error().category(), smithos::core::ErrorCategory::Permission);
    close(sockets[0]);
    close(sockets[1]);
}


TEST(SessionBrokerServerTest, AcceptLoopRejectsNonRootPeerAndStopsCleanly) {
    if (geteuid() == 0) GTEST_SKIP() << "broker must never run as root";

    char pattern[] = "/tmp/smithos-broker-loop-XXXXXX";
    char* directory = mkdtemp(pattern);
    ASSERT_NE(directory, nullptr);
    const std::string runtimeDirectory(directory);
    ASSERT_EQ(chmod(runtimeDirectory.c_str(), 0700), 0);
    auto listener = createUserSessionListener(runtimeDirectory, "test-session", geteuid());
    ASSERT_TRUE(listener.ok()) << listener.error().message();

    int shutdownPipe[2];
    ASSERT_EQ(pipe2(shutdownPipe, O_CLOEXEC | O_NONBLOCK), 0);
    smithos::core::Result<void> loopResult;
    std::thread loop([&] {
        loopResult = runSessionBroker(listener.value().descriptor, 0, shutdownPipe[0]);
    });

    int client = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    ASSERT_GE(client, 0);
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    const auto& socketPath = listener.value().path;
    ASSERT_LT(socketPath.size(), sizeof(address.sun_path));
    std::memcpy(address.sun_path, socketPath.c_str(), socketPath.size() + 1);
    ASSERT_EQ(connect(client, reinterpret_cast<sockaddr*>(&address), sizeof(address)), 0);
    const timeval clientTimeout{2, 0};
    ASSERT_EQ(setsockopt(client, SOL_SOCKET, SO_RCVTIMEO,
                         &clientTimeout, sizeof(clientTimeout)), 0);
    uint8_t responseByte = 0;
    EXPECT_EQ(recv(client, &responseByte, sizeof(responseByte), 0), 0)
        << "broker should close a peer whose UID is not the trusted root backend";
    close(client);

    const uint8_t stop = 1;
    ASSERT_EQ(write(shutdownPipe[1], &stop, sizeof(stop)), 1);
    loop.join();
    EXPECT_TRUE(loopResult.ok());

    close(shutdownPipe[0]);
    close(shutdownPipe[1]);
    EXPECT_TRUE(closeUserSessionListener(listener.value()).ok());
    std::error_code error;
    std::filesystem::remove_all(runtimeDirectory, error);
}


TEST(SessionBrokerServerTest, ReportsExecFailureInsteadOfReturningChildPid) {
    if (geteuid() == 0) GTEST_SKIP() << "broker must be tested as an unprivileged user";

    int sockets[2];
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets), 0);
    smithos::core::Result<void> serverResult;
    std::thread server([&] {
        serverResult = handleLaunchConnection(sockets[1], getuid());
        close(sockets[1]);
    });

    auto packet = encodeLaunchRequest({104, "/definitely/not/a/smithos-executable", {}});
    ASSERT_TRUE(packet.ok());
    ASSERT_TRUE(sendPacket(sockets[0], packet.value()).ok());
    auto responsePacket = receivePacket(sockets[0]);
    ASSERT_TRUE(responsePacket.ok());
    auto response = decodeLaunchResponse(responsePacket.value());
    ASSERT_TRUE(response.ok());
    EXPECT_EQ(response.value().requestId, 104u);
    EXPECT_EQ(response.value().errorCode, ENOENT);
    EXPECT_EQ(response.value().processId, -1);

    server.join();
    EXPECT_TRUE(serverResult.ok());
    close(sockets[0]);
}
