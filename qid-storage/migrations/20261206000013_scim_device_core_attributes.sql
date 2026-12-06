ALTER TABLE scim_devices ADD COLUMN active INTEGER NOT NULL DEFAULT 1;
ALTER TABLE scim_devices ADD COLUMN external_id TEXT;
ALTER TABLE scim_devices ADD COLUMN mud_url TEXT;
