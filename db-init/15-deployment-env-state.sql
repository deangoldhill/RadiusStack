CREATE TABLE IF NOT EXISTS deployment_env_state (
    id TINYINT UNSIGNED PRIMARY KEY,
    CONSTRAINT ck_deployment_env_state_singleton CHECK (id = 1)
) ENGINE=InnoDB;
-- Only empty-volume initialization seeds readiness. Existing databases require the one-shot upgrader.
INSERT INTO deployment_env_state(id) VALUES (1);
