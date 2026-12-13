CREATE TABLE IF NOT EXISTS cloud_assets (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  asset_key TEXT NOT NULL,
  total_size INTEGER NOT NULL CHECK(total_size > 0 AND total_size <= 52428800),
  content_type TEXT NOT NULL,
  chunk_count INTEGER NOT NULL CHECK(chunk_count > 0 AND chunk_count <= 35),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE(project_id, asset_key)
);
CREATE INDEX IF NOT EXISTS cloud_assets_owner_idx ON cloud_assets(user_id, project_id);
CREATE TABLE IF NOT EXISTS cloud_asset_chunks (
  asset_id TEXT NOT NULL REFERENCES cloud_assets(id) ON DELETE CASCADE,
  chunk_index INTEGER NOT NULL CHECK(chunk_index >= 0 AND chunk_index < 35),
  data BLOB NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY(asset_id, chunk_index),
  CHECK(length(data) <= 1500000)
);
