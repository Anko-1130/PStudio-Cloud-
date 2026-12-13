-- Account-level guardrails for the D1-backed Cloud storage phase.
-- These triggers make quotas atomic: concurrent Worker requests cannot race past them.
CREATE TRIGGER IF NOT EXISTS projects_account_limit_before_insert
BEFORE INSERT ON projects
WHEN (SELECT COUNT(*) FROM projects WHERE user_id = NEW.user_id) >= 20
BEGIN
  SELECT RAISE(ABORT, 'PROJECT_LIMIT_REACHED');
END;

CREATE TRIGGER IF NOT EXISTS cloud_assets_account_limit_before_insert
BEFORE INSERT ON cloud_assets
WHEN (
  (SELECT COALESCE(SUM(total_size), 0) FROM cloud_assets WHERE user_id = NEW.user_id)
  + NEW.total_size
) > 188743680
BEGIN
  SELECT RAISE(ABORT, 'CLOUD_STORAGE_LIMIT');
END;

CREATE TRIGGER IF NOT EXISTS cloud_assets_account_limit_before_update
BEFORE UPDATE OF total_size, user_id ON cloud_assets
WHEN (
  (SELECT COALESCE(SUM(total_size), 0) FROM cloud_assets WHERE user_id = NEW.user_id AND id <> OLD.id)
  + NEW.total_size
) > 188743680
BEGIN
  SELECT RAISE(ABORT, 'CLOUD_STORAGE_LIMIT');
END;
