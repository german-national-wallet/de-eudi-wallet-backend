CREATE TABLE mdvm_device_class_revocation_job
(
    id           UUID PRIMARY KEY,
    dry_run      BOOLEAN     NOT NULL,
    started_by   TEXT        NOT NULL,
    started_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at  TIMESTAMPTZ,
    status       TEXT        NOT NULL,
    statistics   JSONB       NOT NULL,
    error        TEXT
);

CREATE UNIQUE INDEX mdvm_device_class_revocation_job_running
    ON mdvm_device_class_revocation_job ((TRUE)) WHERE status = 'RUNNING';

CREATE INDEX mdvm_device_class_revocation_job_started_at ON mdvm_device_class_revocation_job (started_at DESC);
