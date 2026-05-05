use std::{
    env,
    io::{self, Write},
};

use fun_backend::{
    config::Config,
    crypto::CryptoRegistry,
    db,
    error::BackendError,
    rotation::{
        DataKeyRotationOptions, DataKeyRotationReport, resolve_rotation_target, rotate_data_keys,
    },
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
        CliCommand::Rotate(args) => run_rotation(args).await,
    }
}

async fn run_rotation(args: CliArgs) -> Result<(), BackendError> {
    let config = Config::from_env()?;
    let pool = db::connect(&config).await?;
    db::run_migrations(&pool).await?;
    let crypto = CryptoRegistry::from_config(&config);
    let from_key_id = args
        .from_key_id
        .as_deref()
        .map(|value| resolve_rotation_target(value, &crypto))
        .transpose()?;
    let to_key_id = resolve_rotation_target(&args.to_key_id, &crypto)?;
    let options = DataKeyRotationOptions {
        from_key_id,
        all_old: args.all_old,
        to_key_id,
        dry_run: args.dry_run,
        batch_size: args.batch_size,
        operator_id: args.operator_id,
        job_id: args.job_id,
    };
    let report = rotate_data_keys(&pool, &crypto, &options).await?;
    write_report(io::stdout(), &report).map_err(write_error)?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CliCommand {
    Help,
    Rotate(CliArgs),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CliArgs {
    from_key_id: Option<String>,
    all_old: bool,
    to_key_id: String,
    dry_run: bool,
    batch_size: i64,
    operator_id: String,
    job_id: String,
}

fn parse_args(args: impl Iterator<Item = String>) -> Result<CliCommand, BackendError> {
    let mut args = args.peekable();
    if args.peek().is_none() {
        return Ok(CliCommand::Help);
    }
    let mut parsed = CliArgs {
        from_key_id: None,
        all_old: false,
        to_key_id: "active".to_owned(),
        dry_run: false,
        batch_size: 500,
        operator_id: "local-maintenance".to_owned(),
        job_id: {
            let id = Uuid::new_v4();
            format!("data-key-{id}")
        },
    };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => return Ok(CliCommand::Help),
            "--from" => {
                if parsed.from_key_id.is_some() {
                    return Err(config_error("--from may only be provided once."));
                }
                parsed.from_key_id = Some(take_value(&mut args, "--from")?);
            }
            "--all-old" => parsed.all_old = true,
            "--to" => parsed.to_key_id = take_value(&mut args, "--to")?,
            "--dry-run" => parsed.dry_run = true,
            "--batch-size" => {
                parsed.batch_size = take_value(&mut args, "--batch-size")?
                    .parse()
                    .map_err(|_| config_error("--batch-size must be a positive integer."))?;
            }
            "--operator" => parsed.operator_id = take_value(&mut args, "--operator")?,
            "--job-id" => parsed.job_id = take_value(&mut args, "--job-id")?,
            _ => return Err(config_error("unknown rotate-data-keys argument.")),
        }
    }
    Ok(CliCommand::Rotate(parsed))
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

fn write_help(mut writer: impl Write) -> io::Result<()> {
    writeln!(writer, "rotate-data-keys")?;
    writeln!(
        writer,
        "usage: rotate-data-keys (--from <key_id> | --all-old) [--to active|<key_id>] [--dry-run] [--batch-size <rows>] [--operator <id>] [--job-id <id>]"
    )?;
    writeln!(writer, "examples:")?;
    writeln!(
        writer,
        "  cargo run --bin rotate-data-keys -- --from v1 --to v2 --dry-run"
    )?;
    writeln!(
        writer,
        "  cargo run --bin rotate-data-keys -- --all-old --to active --batch-size 500"
    )?;
    Ok(())
}

fn write_report(mut writer: impl Write, report: &DataKeyRotationReport) -> io::Result<()> {
    writeln!(
        writer,
        "data_key_rotation dry_run={} job_id={} operator_id={} active_key_id={} target_key_id={} selected_rows={} reencrypted_rows={} failures={}",
        report.dry_run,
        report.job_id,
        report.operator_id,
        report.active_key_id,
        report.to_key_id,
        report.selected_rows(),
        report.reencrypted_rows(),
        report.has_failures()
    )?;
    for table in &report.tables {
        writeln!(
            writer,
            "table={} selected_rows={} reencrypted_rows={} missing_key_failures={} malformed_envelope_count={} decrypt_failed_count={}",
            table.table_name,
            table.selected_rows,
            table.reencrypted_rows,
            table.missing_key_failures,
            table.malformed_envelope_count,
            table.decrypt_failed_count
        )?;
        for (key_id, count) in &table.rows_by_key_id {
            writeln!(writer, "  key_id={key_id} rows={count}")?;
        }
    }
    Ok(())
}

fn write_error(_: io::Error) -> BackendError {
    BackendError::Config("failed to write data key rotation report.".to_owned())
}

fn config_error(message: &str) -> BackendError {
    BackendError::Config(message.to_owned())
}

#[cfg(test)]
mod tests {
    use super::{CliCommand, parse_args};

    #[test]
    fn parser_accepts_dry_run_from_rotation() {
        let parsed = parse_args(
            [
                "--from",
                "v1",
                "--to",
                "v2",
                "--dry-run",
                "--batch-size",
                "17",
                "--operator",
                "secops",
                "--job-id",
                "job-1",
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .unwrap();

        let CliCommand::Rotate(args) = parsed else {
            panic!("expected rotate command");
        };
        assert_eq!(args.from_key_id.as_deref(), Some("v1"));
        assert_eq!(args.to_key_id, "v2");
        assert!(args.dry_run);
        assert_eq!(args.batch_size, 17);
        assert_eq!(args.operator_id, "secops");
        assert_eq!(args.job_id, "job-1");
    }

    #[test]
    fn parser_accepts_all_old_defaulting_to_active() {
        let parsed = parse_args(["--all-old"].into_iter().map(str::to_owned)).unwrap();

        let CliCommand::Rotate(args) = parsed else {
            panic!("expected rotate command");
        };
        assert!(args.all_old);
        assert_eq!(args.to_key_id, "active");
    }
}
