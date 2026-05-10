use std::{collections::BTreeMap, str::FromStr};

use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::{
    config::normalize_data_key_id,
    crypto::{
        CryptoRegistry, account_email_aad, account_history_aad, account_metadata_aad,
        warden_restricted_evidence_aad,
    },
    error::BackendError,
    metadata::MetadataNamespace,
    model::AccountEventKind,
    warden::repository::warden_code_artifact_aad,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataKeyRotationOptions {
    pub from_key_id: Option<String>,
    pub all_old: bool,
    pub to_key_id: String,
    pub dry_run: bool,
    pub batch_size: i64,
    pub operator_id: String,
    pub job_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataKeyRotationReport {
    pub dry_run: bool,
    pub job_id: String,
    pub operator_id: String,
    pub to_key_id: String,
    pub active_key_id: String,
    pub tables: Vec<DataKeyTableReport>,
}

impl DataKeyRotationReport {
    #[must_use]
    pub fn reencrypted_rows(&self) -> i64 {
        self.tables.iter().map(|table| table.reencrypted_rows).sum()
    }

    #[must_use]
    pub fn selected_rows(&self) -> i64 {
        self.tables.iter().map(|table| table.selected_rows).sum()
    }

    #[must_use]
    pub fn has_failures(&self) -> bool {
        self.tables.iter().any(DataKeyTableReport::has_failures)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataKeyTableReport {
    pub table_name: &'static str,
    pub rows_by_key_id: BTreeMap<String, i64>,
    pub selected_rows: i64,
    pub reencrypted_rows: i64,
    pub missing_key_failures: i64,
    pub malformed_envelope_count: i64,
    pub decrypt_failed_count: i64,
}

impl DataKeyTableReport {
    #[must_use]
    pub fn has_failures(&self) -> bool {
        self.missing_key_failures > 0
            || self.malformed_envelope_count > 0
            || self.decrypt_failed_count > 0
    }
}

#[derive(Debug, Clone)]
struct EncryptedRow {
    id: Uuid,
    key_id: String,
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
    aad: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy)]
enum EncryptedTable {
    AccountEmail,
    AccountPrivateMetadata,
    AccountHistory,
    WardenRestrictedEvidence,
    WardenCodeArtifact,
}

const ENCRYPTED_TABLES: [EncryptedTable; 5] = [
    EncryptedTable::AccountEmail,
    EncryptedTable::AccountPrivateMetadata,
    EncryptedTable::AccountHistory,
    EncryptedTable::WardenRestrictedEvidence,
    EncryptedTable::WardenCodeArtifact,
];

pub async fn rotate_data_keys(
    pool: &PgPool,
    crypto: &CryptoRegistry,
    options: &DataKeyRotationOptions,
) -> Result<DataKeyRotationReport, BackendError> {
    validate_options(crypto, options)?;
    let inspection = inspect_data_keys(pool, crypto, options).await?;
    if options.dry_run {
        return Ok(inspection);
    }
    if inspection.has_failures() {
        return Err(BackendError::Config(
            "data key rotation aborted because dry-run validation found undecryptable rows."
                .to_owned(),
        ));
    }
    apply_data_key_rotation(pool, crypto, options, inspection).await
}

async fn inspect_data_keys(
    pool: &PgPool,
    crypto: &CryptoRegistry,
    options: &DataKeyRotationOptions,
) -> Result<DataKeyRotationReport, BackendError> {
    let mut tables = Vec::with_capacity(ENCRYPTED_TABLES.len());
    for table in ENCRYPTED_TABLES {
        let rows_by_key_id = table.counts_by_key_id(pool).await?;
        let selected_key_ids = selected_key_ids(&rows_by_key_id, options)?;
        let selected_rows = selected_key_ids
            .iter()
            .filter_map(|key_id| rows_by_key_id.get(key_id))
            .sum();
        let missing_key_failures = selected_key_ids
            .iter()
            .filter(|key_id| !crypto.can_decrypt_key_id(key_id))
            .filter_map(|key_id| rows_by_key_id.get(key_id))
            .sum();
        let malformed_envelope_count = if selected_key_ids.is_empty() {
            0
        } else {
            table
                .malformed_envelope_count(pool, &selected_key_ids)
                .await?
        };
        let decrypt_failed_count = if missing_key_failures > 0 || selected_key_ids.is_empty() {
            0
        } else {
            table
                .decrypt_failed_count(pool, crypto, &selected_key_ids, options.batch_size)
                .await?
        };
        tables.push(DataKeyTableReport {
            table_name: table.table_name(),
            rows_by_key_id,
            selected_rows,
            reencrypted_rows: 0,
            missing_key_failures,
            malformed_envelope_count,
            decrypt_failed_count,
        });
    }
    Ok(DataKeyRotationReport {
        dry_run: options.dry_run,
        job_id: options.job_id.clone(),
        operator_id: options.operator_id.clone(),
        to_key_id: options.to_key_id.clone(),
        active_key_id: crypto.active_key_id().to_owned(),
        tables,
    })
}

async fn apply_data_key_rotation(
    pool: &PgPool,
    crypto: &CryptoRegistry,
    options: &DataKeyRotationOptions,
    mut report: DataKeyRotationReport,
) -> Result<DataKeyRotationReport, BackendError> {
    for (index, table) in ENCRYPTED_TABLES.into_iter().enumerate() {
        let selected_key_ids = selected_key_ids(&report.tables[index].rows_by_key_id, options)?;
        let mut reencrypted_rows = 0_i64;
        loop {
            let rows = table
                .fetch_batch(pool, &selected_key_ids, options.batch_size)
                .await?;
            if rows.is_empty() {
                break;
            }
            let mut encrypted_rows = Vec::with_capacity(rows.len());
            for row in rows {
                let Some(aad) = row.aad else {
                    return Err(BackendError::Config(format!(
                        "{} has a row with an unsupported encryption AAD.",
                        table.table_name()
                    )));
                };
                let plaintext =
                    crypto.decrypt_bytes(&row.key_id, &row.nonce, &row.ciphertext, &aad)?;
                let encrypted = crypto.encrypt_bytes(&plaintext, &aad)?;
                if encrypted.key_id != options.to_key_id {
                    return Err(BackendError::Config(
                        "data key rotation target must match the active encryption key.".to_owned(),
                    ));
                }
                encrypted_rows.push((row.id, row.key_id, encrypted));
            }
            let mut tx = pool.begin().await?;
            for (row_id, old_key_id, encrypted) in &encrypted_rows {
                table
                    .update_row(&mut tx, *row_id, old_key_id, encrypted)
                    .await?;
            }
            tx.commit().await?;
            reencrypted_rows += i64::try_from(encrypted_rows.len()).unwrap_or(i64::MAX);
        }
        report.tables[index].reencrypted_rows = reencrypted_rows;
        if reencrypted_rows > 0 {
            insert_rotation_audit(pool, options, &report.tables[index]).await?;
        }
    }
    Ok(report)
}

fn validate_options(
    crypto: &CryptoRegistry,
    options: &DataKeyRotationOptions,
) -> Result<(), BackendError> {
    if options.from_key_id.is_some() == options.all_old {
        return Err(BackendError::Config(
            "data key rotation requires exactly one of --from or --all-old.".to_owned(),
        ));
    }
    if options.to_key_id != crypto.active_key_id() {
        return Err(BackendError::Config(
            "data key rotation --to must resolve to the active data key.".to_owned(),
        ));
    }
    if !crypto.can_decrypt_key_id(&options.to_key_id) {
        return Err(BackendError::Config(
            "data key rotation target key is not loaded.".to_owned(),
        ));
    }
    if let Some(from_key_id) = options.from_key_id.as_deref()
        && from_key_id == options.to_key_id
    {
        return Err(BackendError::Config(
            "data key rotation source and target keys must differ.".to_owned(),
        ));
    }
    if !(1..=5_000).contains(&options.batch_size) {
        return Err(BackendError::Config(
            "data key rotation batch size must be between 1 and 5000.".to_owned(),
        ));
    }
    validate_operator_label("operator", &options.operator_id)?;
    validate_operator_label("job", &options.job_id)?;
    Ok(())
}

fn selected_key_ids(
    rows_by_key_id: &BTreeMap<String, i64>,
    options: &DataKeyRotationOptions,
) -> Result<Vec<String>, BackendError> {
    if let Some(from_key_id) = options.from_key_id.as_deref() {
        return Ok(rows_by_key_id
            .contains_key(from_key_id)
            .then(|| from_key_id.to_owned())
            .into_iter()
            .collect());
    }
    if options.all_old {
        return Ok(rows_by_key_id
            .keys()
            .filter(|key_id| *key_id != &options.to_key_id)
            .cloned()
            .collect());
    }
    Err(BackendError::Config(
        "data key rotation requires a source key selection.".to_owned(),
    ))
}

fn validate_operator_label(label: &'static str, value: &str) -> Result<(), BackendError> {
    if value.is_empty()
        || value.len() > 80
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    {
        return Err(BackendError::Config(format!(
            "data key rotation {label} ID must be a bounded ASCII label."
        )));
    }
    Ok(())
}

impl EncryptedTable {
    const fn table_name(self) -> &'static str {
        match self {
            Self::AccountEmail => "accounts",
            Self::AccountPrivateMetadata => "account_private_metadata",
            Self::AccountHistory => "account_history",
            Self::WardenRestrictedEvidence => "warden_device_restricted_evidence",
            Self::WardenCodeArtifact => "warden_code_artifacts",
        }
    }

    async fn counts_by_key_id(self, pool: &PgPool) -> Result<BTreeMap<String, i64>, BackendError> {
        let sql = match self {
            Self::AccountEmail => {
                "SELECT email_key_id AS key_id, count(*)::bigint AS count FROM accounts GROUP BY email_key_id"
            }
            Self::AccountPrivateMetadata => {
                "SELECT key_id, count(*)::bigint AS count FROM account_private_metadata GROUP BY key_id"
            }
            Self::AccountHistory => {
                "SELECT key_id, count(*)::bigint AS count FROM account_history GROUP BY key_id"
            }
            Self::WardenRestrictedEvidence => {
                "SELECT key_id, count(*)::bigint AS count FROM warden_device_restricted_evidence GROUP BY key_id"
            }
            Self::WardenCodeArtifact => {
                "SELECT encrypted_key_id AS key_id, count(*)::bigint AS count FROM warden_code_artifacts GROUP BY encrypted_key_id"
            }
        };
        let mut counts = BTreeMap::new();
        for row in sqlx::query(sql).fetch_all(pool).await? {
            counts.insert(row.try_get::<String, _>("key_id")?, row.try_get("count")?);
        }
        Ok(counts)
    }

    async fn malformed_envelope_count(
        self,
        pool: &PgPool,
        key_ids: &[String],
    ) -> Result<i64, BackendError> {
        let sql = match self {
            Self::AccountEmail => {
                "SELECT count(*)::bigint AS count FROM accounts WHERE email_key_id = ANY($1) AND (octet_length(email_nonce) <> 12 OR octet_length(email_ciphertext) = 0)"
            }
            Self::AccountPrivateMetadata => {
                "SELECT count(*)::bigint AS count FROM account_private_metadata WHERE key_id = ANY($1) AND (octet_length(nonce) <> 12 OR octet_length(ciphertext) = 0)"
            }
            Self::AccountHistory => {
                "SELECT count(*)::bigint AS count FROM account_history WHERE key_id = ANY($1) AND (octet_length(nonce) <> 12 OR octet_length(ciphertext) = 0)"
            }
            Self::WardenRestrictedEvidence => {
                "SELECT count(*)::bigint AS count FROM warden_device_restricted_evidence WHERE key_id = ANY($1) AND (octet_length(nonce) <> 12 OR octet_length(ciphertext) = 0)"
            }
            Self::WardenCodeArtifact => {
                "SELECT count(*)::bigint AS count FROM warden_code_artifacts WHERE encrypted_key_id = ANY($1) AND (octet_length(encrypted_nonce) <> 12 OR octet_length(encrypted_ciphertext) = 0)"
            }
        };
        sqlx::query(sql)
            .bind(key_ids)
            .fetch_one(pool)
            .await?
            .try_get("count")
            .map_err(BackendError::from)
    }

    async fn decrypt_failed_count(
        self,
        pool: &PgPool,
        crypto: &CryptoRegistry,
        key_ids: &[String],
        batch_size: i64,
    ) -> Result<i64, BackendError> {
        let mut failed = 0_i64;
        let mut after_id = None;
        loop {
            let rows = self
                .fetch_after(pool, key_ids, batch_size, after_id)
                .await?;
            let Some(last_id) = rows.last().map(|row| row.id) else {
                break;
            };
            after_id = Some(last_id);
            for row in rows {
                let Some(aad) = row.aad else {
                    failed += 1;
                    continue;
                };
                if crypto
                    .decrypt_bytes(&row.key_id, &row.nonce, &row.ciphertext, &aad)
                    .is_err()
                {
                    failed += 1;
                }
            }
        }
        Ok(failed)
    }

    async fn fetch_batch(
        self,
        pool: &PgPool,
        key_ids: &[String],
        batch_size: i64,
    ) -> Result<Vec<EncryptedRow>, BackendError> {
        self.fetch_after(pool, key_ids, batch_size, None).await
    }

    async fn fetch_after(
        self,
        pool: &PgPool,
        key_ids: &[String],
        batch_size: i64,
        after_id: Option<Uuid>,
    ) -> Result<Vec<EncryptedRow>, BackendError> {
        if key_ids.is_empty() {
            return Ok(Vec::new());
        }
        let after_id = after_id.unwrap_or(Uuid::nil());
        let sql = match self {
            Self::AccountEmail => {
                r#"
                SELECT id, email_key_id AS key_id, email_nonce AS nonce, email_ciphertext AS ciphertext
                FROM accounts
                WHERE email_key_id = ANY($1) AND id > $2
                ORDER BY id
                LIMIT $3
                "#
            }
            Self::AccountPrivateMetadata => {
                r#"
                SELECT id, account_id, namespace, key_id, nonce, ciphertext
                FROM account_private_metadata
                WHERE key_id = ANY($1) AND id > $2
                ORDER BY id
                LIMIT $3
                "#
            }
            Self::AccountHistory => {
                r#"
                SELECT id, account_id, event_kind::text AS event_kind, key_id, nonce, ciphertext
                FROM account_history
                WHERE key_id = ANY($1) AND id > $2
                ORDER BY id
                LIMIT $3
                "#
            }
            Self::WardenRestrictedEvidence => {
                r#"
                SELECT id, key_id, nonce, ciphertext
                FROM warden_device_restricted_evidence
                WHERE key_id = ANY($1) AND id > $2
                ORDER BY id
                LIMIT $3
                "#
            }
            Self::WardenCodeArtifact => {
                r#"
                SELECT id, encrypted_key_id AS key_id, encrypted_nonce AS nonce, encrypted_ciphertext AS ciphertext
                FROM warden_code_artifacts
                WHERE encrypted_key_id = ANY($1) AND id > $2
                ORDER BY id
                LIMIT $3
                "#
            }
        };
        sqlx::query(sql)
            .bind(key_ids)
            .bind(after_id)
            .bind(batch_size)
            .fetch_all(pool)
            .await?
            .into_iter()
            .map(|row| self.row_from_sql(row))
            .collect()
    }

    fn row_from_sql(self, row: sqlx::postgres::PgRow) -> Result<EncryptedRow, BackendError> {
        let id: Uuid = row.try_get("id")?;
        let key_id = row.try_get("key_id")?;
        let nonce = row.try_get("nonce")?;
        let ciphertext = row.try_get("ciphertext")?;
        let aad = match self {
            Self::AccountEmail => Some(account_email_aad(id)),
            Self::AccountPrivateMetadata => {
                let account_id: Uuid = row.try_get("account_id")?;
                let namespace_text: String = row.try_get("namespace")?;
                MetadataNamespace::from_str(&namespace_text)
                    .ok()
                    .map(|namespace| account_metadata_aad(account_id, namespace))
            }
            Self::AccountHistory => {
                let account_id: Uuid = row.try_get("account_id")?;
                let event_kind_text: String = row.try_get("event_kind")?;
                AccountEventKind::from_str(&event_kind_text)
                    .ok()
                    .map(|event_kind| account_history_aad(account_id, event_kind, id))
            }
            Self::WardenRestrictedEvidence => Some(warden_restricted_evidence_aad(id)),
            Self::WardenCodeArtifact => Some(warden_code_artifact_aad(id)),
        };
        Ok(EncryptedRow {
            id,
            key_id,
            nonce,
            ciphertext,
            aad,
        })
    }

    async fn update_row(
        self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        id: Uuid,
        old_key_id: &str,
        encrypted: &crate::crypto::EncryptedBlob,
    ) -> Result<(), BackendError> {
        let sql = match self {
            Self::AccountEmail => {
                r#"
                UPDATE accounts
                SET email_key_id = $2, email_nonce = $3, email_ciphertext = $4, updated_at = now()
                WHERE id = $1 AND email_key_id = $5
                "#
            }
            Self::AccountPrivateMetadata => {
                r#"
                UPDATE account_private_metadata
                SET key_id = $2, nonce = $3, ciphertext = $4, updated_at = now()
                WHERE id = $1 AND key_id = $5
                "#
            }
            Self::AccountHistory => {
                r#"
                UPDATE account_history
                SET key_id = $2, nonce = $3, ciphertext = $4
                WHERE id = $1 AND key_id = $5
                "#
            }
            Self::WardenRestrictedEvidence => {
                r#"
                UPDATE warden_device_restricted_evidence
                SET key_id = $2, nonce = $3, ciphertext = $4
                WHERE id = $1 AND key_id = $5
                "#
            }
            Self::WardenCodeArtifact => {
                r#"
                UPDATE warden_code_artifacts
                SET encrypted_key_id = $2, encrypted_nonce = $3, encrypted_ciphertext = $4
                WHERE id = $1 AND encrypted_key_id = $5
                "#
            }
        };
        let result = sqlx::query(sql)
            .bind(id)
            .bind(&encrypted.key_id)
            .bind(&encrypted.nonce)
            .bind(&encrypted.ciphertext)
            .bind(old_key_id)
            .execute(&mut **tx)
            .await?;
        if result.rows_affected() != 1 {
            return Err(BackendError::Config(
                "data key rotation row changed before update; rerun dry-run.".to_owned(),
            ));
        }
        Ok(())
    }
}

async fn insert_rotation_audit(
    pool: &PgPool,
    options: &DataKeyRotationOptions,
    table_report: &DataKeyTableReport,
) -> Result<(), BackendError> {
    let old_key_ids = if let Some(from_key_id) = options.from_key_id.as_deref() {
        vec![from_key_id.to_owned()]
    } else {
        table_report
            .rows_by_key_id
            .keys()
            .filter(|key_id| *key_id != &options.to_key_id)
            .cloned()
            .collect()
    };
    for old_key_id in old_key_ids {
        let row_count = table_report
            .rows_by_key_id
            .get(&old_key_id)
            .copied()
            .unwrap_or_default();
        if row_count == 0 {
            continue;
        }
        sqlx::query!(
            r#"
            INSERT INTO data_key_rotation_audit (
              job_id,
              operator_id,
              table_name,
              old_key_id,
              new_key_id,
              row_count,
              missing_key_failures,
              malformed_envelope_count
            )
            VALUES ($1, $2, $3, $4, $5, $6, 0, 0)
            "#,
            options.job_id,
            options.operator_id,
            table_report.table_name,
            old_key_id,
            options.to_key_id,
            row_count
        )
        .execute(pool)
        .await?;
    }
    Ok(())
}

pub fn resolve_rotation_target(
    value: &str,
    crypto: &CryptoRegistry,
) -> Result<String, BackendError> {
    if value == "active" {
        return Ok(crypto.active_key_id().to_owned());
    }
    normalize_data_key_id(value)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use sqlx::PgPool;
    use uuid::Uuid;

    use super::{DataKeyRotationOptions, rotate_data_keys};
    use crate::{
        config::{
            Config, DataRetentionPolicy, RegistrationDefaultRole, RequestBodyLimits,
            WardenRouteVariantConfig,
        },
        crypto::{CryptoRegistry, account_email_aad},
        db::DbPoolConfig,
        passwords::PasswordWorkConfig,
        rate_limit::AbuseRateLimiterConfig,
    };

    fn registry(active_key_id: &str) -> CryptoRegistry {
        let mut data_keys = BTreeMap::new();
        data_keys.insert("v1".to_owned(), *b"0123456789abcdef0123456789abcdef");
        data_keys.insert("v2".to_owned(), *b"fun-backend-dev-data-key-0000001");
        CryptoRegistry::from_config(&Config {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            public_base_url: "http://127.0.0.1:0".to_owned(),
            database_url: "postgres://unused".to_owned(),
            token_hash_key: *b"0123456789abcdef0123456789abcdef",
            email_lookup_key: *b"fedcba9876543210fedcba9876543210",
            warden_root_key: *b"fun-warden-root-key-dev-00000001",
            data_keys,
            active_data_key_id: active_key_id.to_owned(),
            dev_mode: false,
            dev_return_verification_token: false,
            registration_default_role: RegistrationDefaultRole::None,
            db_pool: DbPoolConfig::test_fast(),
            password_work: PasswordWorkConfig::test_fast(),
            rate_limiter: AbuseRateLimiterConfig::test_in_memory(),
            request_body_limits: RequestBodyLimits::production_default().unwrap(),
            observer_storage_root: "target/fun-backend-test-observer".to_owned(),
            warden_route_variants: WardenRouteVariantConfig::test_default(),
            retention_policy: DataRetentionPolicy::production_default().unwrap(),
            enable_readable_api_routes: false,
        })
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn rotation_dry_run_does_not_mutate(
        pool: PgPool,
    ) -> Result<(), crate::error::BackendError> {
        let account_id = insert_v1_account(&pool).await?;
        let crypto = registry("v2");
        let options = options(true);

        let report = rotate_data_keys(&pool, &crypto, &options).await?;
        let key_id = account_key_id(&pool, account_id).await?;

        assert_eq!(report.selected_rows(), 1);
        assert_eq!(report.reencrypted_rows(), 0);
        assert_eq!(key_id, "v1");
        Ok(())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn rotation_reencrypts_rows_and_is_idempotent(
        pool: PgPool,
    ) -> Result<(), crate::error::BackendError> {
        let account_id = insert_v1_account(&pool).await?;
        let crypto = registry("v2");
        let options = options(false);

        let report = rotate_data_keys(&pool, &crypto, &options).await?;
        let row = sqlx::query!(
            r#"
            SELECT email_key_id AS "key_id!", email_nonce AS "nonce!", email_ciphertext AS "ciphertext!"
            FROM accounts
            WHERE id = $1
            "#,
            account_id
        )
        .fetch_one(&pool)
        .await?;
        let plaintext = crypto.decrypt_bytes(
            &row.key_id,
            &row.nonce,
            &row.ciphertext,
            &account_email_aad(account_id),
        )?;
        let rerun = rotate_data_keys(&pool, &crypto, &options).await?;
        let audit_count = sqlx::query_scalar!(
            r#"SELECT count(*)::bigint AS "count!" FROM data_key_rotation_audit"#
        )
        .fetch_one(&pool)
        .await?;

        assert_eq!(report.reencrypted_rows(), 1);
        assert_eq!(row.key_id, "v2");
        assert_eq!(plaintext, b"rotate@example.test");
        assert_eq!(rerun.reencrypted_rows(), 0);
        assert_eq!(audit_count, 1);
        Ok(())
    }

    fn options(dry_run: bool) -> DataKeyRotationOptions {
        DataKeyRotationOptions {
            from_key_id: Some("v1".to_owned()),
            all_old: false,
            to_key_id: "v2".to_owned(),
            dry_run,
            batch_size: 100,
            operator_id: "test-operator".to_owned(),
            job_id: "test-job".to_owned(),
        }
    }

    async fn insert_v1_account(pool: &PgPool) -> Result<Uuid, crate::error::BackendError> {
        let crypto = registry("v1");
        let account_id = Uuid::new_v4();
        let encrypted =
            crypto.encrypt_bytes(b"rotate@example.test", &account_email_aad(account_id))?;
        sqlx::query!(
            r#"
            INSERT INTO accounts (
              id,
              subject_id,
              status,
              email_lookup_hash,
              email_ciphertext,
              email_nonce,
              email_key_id
            )
            VALUES ($1, $2, 'pending_verification', $3, $4, $5, $6)
            "#,
            account_id,
            Uuid::new_v4(),
            [8_u8; 32].as_slice(),
            encrypted.ciphertext,
            encrypted.nonce,
            encrypted.key_id
        )
        .execute(pool)
        .await?;
        Ok(account_id)
    }

    async fn account_key_id(
        pool: &PgPool,
        account_id: Uuid,
    ) -> Result<String, crate::error::BackendError> {
        sqlx::query_scalar!(
            r#"SELECT email_key_id AS "key_id!" FROM accounts WHERE id = $1"#,
            account_id
        )
        .fetch_one(pool)
        .await
        .map_err(crate::error::BackendError::from)
    }
}
