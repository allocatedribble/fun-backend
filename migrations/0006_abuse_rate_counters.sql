CREATE TABLE abuse_rate_counters (
    bucket_start timestamptz NOT NULL,
    window_seconds integer NOT NULL,
    endpoint text NOT NULL,
    dimension text NOT NULL,
    discriminator bytea NOT NULL,
    count bigint NOT NULL DEFAULT 0,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (
        bucket_start,
        window_seconds,
        endpoint,
        dimension,
        discriminator
    )
);

CREATE INDEX abuse_rate_counters_updated_idx
    ON abuse_rate_counters (updated_at);
