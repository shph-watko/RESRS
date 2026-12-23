CREATE TABLE IF NOT EXISTS staff_auth (
  username TEXT PRIMARY KEY,
  password_hash TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
