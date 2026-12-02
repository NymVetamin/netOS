CREATE TABLE user_preferences (
    username TEXT PRIMARY KEY REFERENCES users(username) ON DELETE CASCADE,
    show_hints INTEGER NOT NULL DEFAULT 1 CHECK(show_hints IN (0, 1))
);
