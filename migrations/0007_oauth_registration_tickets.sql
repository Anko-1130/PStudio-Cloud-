CREATE TABLE IF NOT EXISTS oauth_registration_tickets (
  ticket_hash TEXT PRIMARY KEY,
  provider TEXT NOT NULL,
  subject TEXT NOT NULL,
  display_name TEXT,
  avatar_url TEXT,
  return_origin TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_oauth_registration_tickets_expiry ON oauth_registration_tickets(expires_at);
