-- Phase 3.4 of the project quality runway, store 2 of 7.
--
-- `warden_route_manifest_issues` is the durable replacement for the no-op
-- `InMemoryWardenVariantStores::record_route_manifest_issue` impl. Each row
-- records that a (route_family_digest, release_epoch) pair was issued, with
-- the timestamp the backend observed. The trait method returns
-- `Result<(), BackendError>`; INSERT failures (including primary-key
-- collisions on duplicate issuance under retry) are surfaced as
-- BackendError so callers can decide retry policy themselves.

CREATE TABLE warden_route_manifest_issues (
    route_family_digest bytea NOT NULL,
    release_epoch       bigint NOT NULL,
    recorded_at         timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (route_family_digest, release_epoch)
);

CREATE INDEX warden_route_manifest_issues_release_epoch_idx
    ON warden_route_manifest_issues (release_epoch DESC);

CREATE INDEX warden_route_manifest_issues_recorded_at_idx
    ON warden_route_manifest_issues (recorded_at DESC);
