use std::{
    env,
    io::{self, Write},
    sync::Arc,
};

use fun_backend::{
    authorization,
    config::Config,
    db,
    error::BackendError,
    lifecycle::{
        AccountAnonymizationReport, AccountAnonymizationRequest, PrivacyCleanupReport,
        anonymize_account, cleanup_expired_data,
    },
    state::AppState,
};
use uuid::Uuid;

#[tokio::main]
async fn main() -> Result<(), BackendError> {
    let _ = dotenvy::dotenv();
    match parse_args(env::args().skip(1))? {
        CliCommand::Help => {
            write_help(io::stdout()).map_err(write_error)?;
            Ok(())
        }
        CliCommand::Cleanup => run_cleanup().await,
        CliCommand::DeleteAccount(args) => run_delete_account(args).await,
    }
}

async fn run_cleanup() -> Result<(), BackendError> {
    let config = Config::from_env()?;
    let pool = db::connect(&config).await?;
    db::run_migrations(&pool).await?;
    let report = cleanup_expired_data(&pool, config.retention_policy).await?;
    write_cleanup_report(io::stdout(), &report).map_err(write_error)?;
    Ok(())
}

async fn run_delete_account(args: DeleteAccountArgs) -> Result<(), BackendError> {
    if args.subject_id != args.confirm_subject_id {
        return Err(config_error(
            "--confirm-subject-id must exactly match --subject-id.",
        ));
    }
    let config = Arc::new(Config::from_env()?);
    let pool = db::connect(&config).await?;
    db::run_migrations(&pool).await?;
    authorization::seed_default_roles(&pool).await?;
    let state = AppState::try_new(pool, config)?;
    let report = anonymize_account(
        &state,
        AccountAnonymizationRequest {
            target_subject_id: args.subject_id,
            actor_account_id: args.actor_account_id,
        },
    )
    .await?;
    write_anonymization_report(io::stdout(), &report).map_err(write_error)?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CliCommand {
    Help,
    Cleanup,
    DeleteAccount(DeleteAccountArgs),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DeleteAccountArgs {
    subject_id: Uuid,
    confirm_subject_id: Uuid,
    actor_account_id: Uuid,
}

fn parse_args(args: impl Iterator<Item = String>) -> Result<CliCommand, BackendError> {
    let mut args = args.peekable();
    let Some(command) = args.next() else {
        return Ok(CliCommand::Help);
    };
    match command.as_str() {
        "--help" | "-h" | "help" => Ok(CliCommand::Help),
        "cleanup" => {
            reject_extra_args(&mut args, "cleanup")?;
            Ok(CliCommand::Cleanup)
        }
        "delete-account" => parse_delete_account_args(args),
        _ => Err(config_error("unknown privacy-maintenance command.")),
    }
}

fn parse_delete_account_args(
    args: impl Iterator<Item = String>,
) -> Result<CliCommand, BackendError> {
    let mut args = args.peekable();
    let mut subject_id = None;
    let mut confirm_subject_id = None;
    let mut actor_account_id = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--subject-id" => subject_id = Some(parse_uuid_arg(&mut args, "--subject-id")?),
            "--confirm-subject-id" => {
                confirm_subject_id = Some(parse_uuid_arg(&mut args, "--confirm-subject-id")?);
            }
            "--actor-account-id" => {
                actor_account_id = Some(parse_uuid_arg(&mut args, "--actor-account-id")?);
            }
            _ => return Err(config_error("unknown delete-account argument.")),
        }
    }
    Ok(CliCommand::DeleteAccount(DeleteAccountArgs {
        subject_id: subject_id
            .ok_or_else(|| config_error("delete-account requires --subject-id."))?,
        confirm_subject_id: confirm_subject_id
            .ok_or_else(|| config_error("delete-account requires --confirm-subject-id."))?,
        actor_account_id: actor_account_id
            .ok_or_else(|| config_error("delete-account requires --actor-account-id."))?,
    }))
}

fn parse_uuid_arg(
    args: &mut impl Iterator<Item = String>,
    flag: &'static str,
) -> Result<Uuid, BackendError> {
    let value = take_value(args, flag)?;
    value
        .parse()
        .map_err(|_| config_error(&format!("{flag} must be a UUID.")))
}

fn take_value(
    args: &mut impl Iterator<Item = String>,
    flag: &'static str,
) -> Result<String, BackendError> {
    let Some(value) = args.next() else {
        return Err(config_error(&format!("{flag} requires a value.")));
    };
    if value.starts_with("--") {
        return Err(config_error(&format!("{flag} requires a value.")));
    }
    Ok(value)
}

fn reject_extra_args(
    args: &mut impl Iterator<Item = String>,
    command: &'static str,
) -> Result<(), BackendError> {
    if args.next().is_some() {
        return Err(config_error(&format!(
            "{command} does not accept arguments."
        )));
    }
    Ok(())
}

fn write_help(mut writer: impl Write) -> io::Result<()> {
    writeln!(writer, "privacy-maintenance")?;
    writeln!(writer, "usage:")?;
    writeln!(writer, "  privacy-maintenance cleanup")?;
    writeln!(
        writer,
        "  privacy-maintenance delete-account --subject-id <uuid> --confirm-subject-id <uuid> --actor-account-id <uuid>"
    )?;
    writeln!(writer, "examples:")?;
    writeln!(writer, "  cargo run --bin privacy-maintenance -- cleanup")?;
    writeln!(
        writer,
        "  cargo run --bin privacy-maintenance -- delete-account --subject-id 00000000-0000-0000-0000-000000000000 --confirm-subject-id 00000000-0000-0000-0000-000000000000 --actor-account-id 11111111-1111-1111-1111-111111111111"
    )?;
    Ok(())
}

fn write_cleanup_report(mut writer: impl Write, report: &PrivacyCleanupReport) -> io::Result<()> {
    writeln!(
        writer,
        "privacy_cleanup sessions_deleted={} tickets_deleted={} verification_tokens_deleted={} warden_challenges_deleted={} restricted_evidence_deleted={} audit_events_deleted={} artifacts_deleted={} artifacts_retained_for_investigation={} idempotency_records_deleted={}",
        report.sessions_deleted,
        report.tickets_deleted,
        report.verification_tokens_deleted,
        report.warden_challenges_deleted,
        report.restricted_evidence_deleted,
        report.audit_events_deleted,
        report.artifacts_deleted,
        report.artifacts_retained_for_investigation,
        report.idempotency_records_deleted
    )
}

fn write_anonymization_report(
    mut writer: impl Write,
    report: &AccountAnonymizationReport,
) -> io::Result<()> {
    writeln!(
        writer,
        "account_anonymization subject_id={} account_id={} changed={} sessions_revoked={} tickets_revoked={} credentials_deleted={} verification_tokens_deleted={} roles_deleted={} private_metadata_deleted={} account_history_deleted={} device_links_unlinked={}",
        report.target_subject_id,
        report.account_id,
        report.changed,
        report.sessions_revoked,
        report.tickets_revoked,
        report.credentials_deleted,
        report.verification_tokens_deleted,
        report.roles_deleted,
        report.private_metadata_deleted,
        report.account_history_deleted,
        report.device_links_unlinked
    )
}

fn write_error(_: io::Error) -> BackendError {
    BackendError::Config("failed to write privacy maintenance report.".to_owned())
}

fn config_error(message: &str) -> BackendError {
    BackendError::Config(message.to_owned())
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::{CliCommand, parse_args};

    #[test]
    fn parser_accepts_cleanup_command() {
        assert_eq!(
            parse_args(["cleanup"].into_iter().map(str::to_owned)).unwrap(),
            CliCommand::Cleanup
        );
    }

    #[test]
    fn parser_requires_confirmed_delete_account_ids() {
        let subject_id = Uuid::new_v4();
        let actor_account_id = Uuid::new_v4();
        let subject_id_arg = subject_id.to_string();
        let actor_account_id_arg = actor_account_id.to_string();
        let parsed = parse_args(
            [
                "delete-account",
                "--subject-id",
                &subject_id_arg,
                "--confirm-subject-id",
                &subject_id_arg,
                "--actor-account-id",
                &actor_account_id_arg,
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .unwrap();

        let CliCommand::DeleteAccount(args) = parsed else {
            panic!("expected delete-account command");
        };
        assert_eq!(args.subject_id, subject_id);
        assert_eq!(args.confirm_subject_id, subject_id);
        assert_eq!(args.actor_account_id, actor_account_id);
    }
}
