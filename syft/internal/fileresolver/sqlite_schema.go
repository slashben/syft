package fileresolver

import (
	"database/sql"
	"fmt"

	_ "modernc.org/sqlite"
)

const sqliteSchema = `
CREATE TABLE files (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	real_path TEXT NOT NULL,
	basename TEXT NOT NULL,
	extension TEXT NOT NULL DEFAULT '',
	file_type INTEGER NOT NULL DEFAULT 0,
	mime_type TEXT NOT NULL DEFAULT '',
	is_executable BOOLEAN NOT NULL DEFAULT 0,
	size INTEGER NOT NULL DEFAULT 0,
	mode INTEGER NOT NULL DEFAULT 0,
	user_id INTEGER NOT NULL DEFAULT -1,
	group_id INTEGER NOT NULL DEFAULT -1,
	link_destination TEXT NOT NULL DEFAULT ''
);

CREATE TABLE access_paths (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	access_path TEXT NOT NULL,
	real_path TEXT NOT NULL
);
`

const sqliteIndexes = `
CREATE INDEX idx_files_real_path ON files(real_path);
CREATE INDEX idx_files_basename ON files(basename);
CREATE INDEX idx_files_extension ON files(extension);
CREATE INDEX idx_files_mime ON files(mime_type);
CREATE INDEX idx_files_type ON files(file_type);
CREATE INDEX idx_files_executable ON files(is_executable) WHERE is_executable = 1;
CREATE INDEX idx_access_path ON access_paths(access_path);
CREATE INDEX idx_access_real ON access_paths(real_path);
`

func createSQLiteDB(dbPath string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("unable to open sqlite database: %w", err)
	}

	// WAL mode for concurrent read access
	if _, err := db.Exec("PRAGMA journal_mode=WAL"); err != nil {
		db.Close()
		return nil, fmt.Errorf("unable to set WAL mode: %w", err)
	}

	// Reduce page cache to minimize heap usage (default is ~2MB)
	if _, err := db.Exec("PRAGMA cache_size=-2000"); err != nil {
		db.Close()
		return nil, fmt.Errorf("unable to set cache size: %w", err)
	}

	if _, err := db.Exec(sqliteSchema); err != nil {
		db.Close()
		return nil, fmt.Errorf("unable to create schema: %w", err)
	}

	return db, nil
}

func createSQLiteIndexes(db *sql.DB) error {
	_, err := db.Exec(sqliteIndexes)
	if err != nil {
		return fmt.Errorf("unable to create indexes: %w", err)
	}
	return nil
}
