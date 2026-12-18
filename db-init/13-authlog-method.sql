-- Historical rows and terminals without a known method remain NULL.
ALTER TABLE radpostauth ADD COLUMN auth_method VARCHAR(16)
    CHARACTER SET ascii COLLATE ascii_bin NULL DEFAULT NULL;
