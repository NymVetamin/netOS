CREATE TABLE panel_access (
    username TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 1,
    permissions TEXT NOT NULL DEFAULT '{}'
);
CREATE TRIGGER users_panel_access AFTER INSERT ON users
BEGIN INSERT OR IGNORE INTO panel_access(username) VALUES(NEW.username); END;
