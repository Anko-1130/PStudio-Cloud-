import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const migration = readFileSync(new URL('../migrations/0008_cloud_storage_quotas.sql', import.meta.url), 'utf8');

test('Cloud account project quota is enforced atomically by D1', () => {
  assert.match(migration, /projects_account_limit_before_insert/);
  assert.match(migration, /COUNT\(\*\).*projects/s);
  assert.match(migration, /RAISE\(ABORT, 'PROJECT_LIMIT_REACHED'\)/);
});

test('Cloud binary quota is enforced on insert and update, including staged replacements', () => {
  assert.match(migration, /cloud_assets_account_limit_before_insert/);
  assert.match(migration, /cloud_assets_account_limit_before_update/);
  assert.match(migration, /SUM\(total_size\).*user_id = NEW\.user_id/s);
  assert.match(migration, /id <> OLD\.id/);
  assert.match(migration, /188743680/);
  assert.match(migration, /RAISE\(ABORT, 'CLOUD_STORAGE_LIMIT'\)/);
});
