-- Apply once to an existing CloudRec database before starting the upgraded server.
ALTER TABLE `user` ADD COLUMN `session_version` BIGINT UNSIGNED NOT NULL DEFAULT 0;
