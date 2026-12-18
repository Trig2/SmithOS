#include <gtest/gtest.h>
#include <smithos/storage/database.hpp>
#include <filesystem>

using namespace smithos::storage;

TEST(DatabaseTest, OpenAndClose) {
    namespace fs = std::filesystem;
    fs::path tmp = fs::temp_directory_path() / "smithos_db_test.sqlite";

    Database db;
    EXPECT_FALSE(db.isOpen());
    ASSERT_TRUE(db.open(tmp.string()).ok());
    EXPECT_TRUE(db.isOpen());
    EXPECT_NE(db.handle(), nullptr);
    db.close();
    EXPECT_FALSE(db.isOpen());

    fs::remove(tmp);
}

TEST(DatabaseTest, ExecuteCreateTable) {
    namespace fs = std::filesystem;
    fs::path tmp = fs::temp_directory_path() / "smithos_db_test2.sqlite";

    Database db;
    ASSERT_TRUE(db.open(tmp.string()).ok());
    ASSERT_TRUE(db.execute(
        "CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT)"
    ).ok());
    ASSERT_TRUE(db.execute(
        "INSERT INTO kv (key, value) VALUES ('foo', 'bar')"
    ).ok());
    db.close();
    fs::remove(tmp);
}

TEST(DatabaseTest, OpenMissingDirectoryFails) {
    Database db;
    auto res = db.open("/nonexistent_dir_xyz/db.sqlite");
    EXPECT_FALSE(res.ok());
    EXPECT_FALSE(db.isOpen());
}
