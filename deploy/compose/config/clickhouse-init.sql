-- Local/CI bootstrap for the rebuildable reporting projection. PostgreSQL
-- remains authoritative; this table contains only allowlisted report columns.
CREATE TABLE IF NOT EXISTS sms.reporting_projections_v1
(
    tenant_id String,
    `projection` LowCardinality(String),
    projection_version UInt32,
    insert_id String,
    batch_hash FixedString(64),
    row_count UInt32,
    row_kind Enum8('receipt' = 1, 'data' = 2),
    row_key String,
    occurred_at DateTime64(9, 'UTC'),
    values_json String CODEC(ZSTD(3)),
    inserted_at DateTime64(9, 'UTC')
)
ENGINE = ReplacingMergeTree(inserted_at)
ORDER BY
(
    tenant_id,
    `projection`,
    insert_id,
    row_kind,
    row_key,
    occurred_at
)
SETTINGS index_granularity = 8192;
