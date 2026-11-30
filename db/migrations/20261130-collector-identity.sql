-- Run once on existing installations, with the old server and collectors stopped.
ALTER TABLE agent_registry_token
    ADD COLUMN device_id CHAR(64) DEFAULT NULL COMMENT 'SHA-256 identity bound at first enrollment',
    ADD INDEX idx_agent_enrollment (once_token);
ALTER TABLE agent_registry ADD INDEX idx_agent_session (persistent_token);
ALTER TABLE collector_record ADD INDEX idx_collector_record_account (cloud_account_id, platform, id);
