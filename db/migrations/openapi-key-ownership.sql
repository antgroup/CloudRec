-- Apply once to an existing CloudRec database before starting the upgraded server.
-- Existing keys deliberately have no owner UID. Each integration must use a newly issued key.
ALTER TABLE `open_api_auth`
    ADD COLUMN `owner_uid` bigint unsigned DEFAULT NULL COMMENT 'immutable user primary key',
    ADD INDEX `idx_open_api_owner` (`owner_uid`);
