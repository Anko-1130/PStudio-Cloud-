PRAGMA foreign_keys = ON;
ALTER TABLE oauth_states
  ADD COLUMN intent TEXT NOT NULL DEFAULT 'login'
  CHECK(intent IN ('login','register'));
