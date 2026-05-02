use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};

use argon2::{
    Argon2,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng},
};
use salvo::{http::StatusCode, prelude::*, serve_static::StaticDir};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use uuid::Uuid;

static BACKEND: OnceLock<Arc<BackendState>> = OnceLock::new();

#[derive(Debug, Clone)]
struct AccountRecord {
    id: Uuid,
    email: String,
    display_name: String,
    password_verifier: String,
    avatar_url: String,
}

#[derive(Debug, Default)]
struct BackendState {
    accounts_by_email: RwLock<HashMap<String, AccountRecord>>,
    sessions: RwLock<HashMap<String, Uuid>>,
    tickets: RwLock<HashMap<String, BackendTicket>>,
}

#[derive(Debug, Deserialize)]
struct AccountRequest {
    email: String,
    password: String,
    display_name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TicketRequest {
    session_token: String,
    audience: Option<String>,
}

#[derive(Debug, Serialize, Clone)]
struct AccountProfile {
    id: Uuid,
    email: String,
    display_name: String,
    handle: String,
    avatar_url: String,
}

#[derive(Debug, Serialize, Clone)]
struct BackendTicket {
    ticket_id: String,
    audience: String,
    account_id: Uuid,
    expires_unix_ms: u64,
}

#[derive(Debug, Serialize)]
struct AuthResponse {
    profile: AccountProfile,
    session_token: String,
    ticket: BackendTicket,
}

#[derive(Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
    service: &'static str,
    accounts: usize,
}

#[derive(Debug, Serialize)]
struct ErrorResponse {
    error: &'static str,
    message: String,
}

#[tokio::main]
async fn main() {
    let bind = std::env::var("FUN_BACKEND_ADDR").unwrap_or_else(|_| "127.0.0.1:8787".to_owned());
    let addr: SocketAddr = bind.parse().expect("FUN_BACKEND_ADDR must be host:port");
    let state = Arc::new(BackendState::default());
    BACKEND
        .set(state)
        .expect("backend state should be initialized once");

    let api = Router::with_path("api")
        .push(Router::with_path("health").get(health))
        .push(Router::with_path("account/register").post(register_account))
        .push(Router::with_path("account/login").post(login_account))
        .push(Router::with_path("auth/ticket").post(request_ticket))
        .push(Router::with_path("profile/me").get(profile_me));
    let frontend = Router::with_path("{*path}").get(
        StaticDir::new(["frontend/dist", "frontend"])
            .include_dot_files(false)
            .defaults("index.html")
            .fallback("index.html"),
    );
    let router = Router::new().push(api).push(frontend);

    let acceptor = TcpListener::new(addr).bind().await;
    Server::new(acceptor).serve(router).await;
}

#[handler]
async fn health() -> Json<HealthResponse> {
    let accounts = backend().accounts_by_email.read().await.len();
    Json(HealthResponse {
        status: "ok",
        service: "fun-backend",
        accounts,
    })
}

#[handler]
async fn register_account(req: &mut Request, res: &mut Response) {
    let Some(payload) = parse_account_request(req, res).await else {
        return;
    };
    let email = normalize_email(&payload.email);
    if email.is_empty() || payload.password.len() < 8 {
        render_error(
            res,
            StatusCode::BAD_REQUEST,
            "invalid_account",
            "Email is required and password must be at least 8 characters.",
        );
        return;
    }

    let password_verifier = match password_verifier(&payload.password) {
        Ok(verifier) => verifier,
        Err(_) => {
            render_error(
                res,
                StatusCode::INTERNAL_SERVER_ERROR,
                "password_verifier_failed",
                "Could not prepare the password verifier.",
            );
            return;
        }
    };

    let account = AccountRecord {
        id: Uuid::new_v4(),
        email: email.clone(),
        display_name: payload
            .display_name
            .unwrap_or_else(|| display_name_from_email(&email)),
        password_verifier,
        avatar_url: avatar_data_url(&email),
    };

    let mut accounts = backend().accounts_by_email.write().await;
    if accounts.contains_key(&email) {
        render_error(
            res,
            StatusCode::CONFLICT,
            "account_exists",
            "An account already exists for this email.",
        );
        return;
    }
    accounts.insert(email, account.clone());
    drop(accounts);

    res.render(Json(create_auth_response(&account, "fun-backend").await));
}

#[handler]
async fn login_account(req: &mut Request, res: &mut Response) {
    let Some(payload) = parse_account_request(req, res).await else {
        return;
    };
    let email = normalize_email(&payload.email);
    let account = backend()
        .accounts_by_email
        .read()
        .await
        .get(&email)
        .cloned();

    let Some(account) = account else {
        render_error(
            res,
            StatusCode::UNAUTHORIZED,
            "login_failed",
            "No account matched these credentials.",
        );
        return;
    };

    if !verify_password(&payload.password, &account.password_verifier) {
        render_error(
            res,
            StatusCode::UNAUTHORIZED,
            "login_failed",
            "No account matched these credentials.",
        );
        return;
    }

    res.render(Json(create_auth_response(&account, "fun-backend").await));
}

#[handler]
async fn request_ticket(req: &mut Request, res: &mut Response) {
    let payload = match req.parse_json::<TicketRequest>().await {
        Ok(payload) => payload,
        Err(error) => {
            render_error(
                res,
                StatusCode::BAD_REQUEST,
                "invalid_ticket_request",
                format!("Could not parse ticket request: {error}"),
            );
            return;
        }
    };
    let account_id = backend()
        .sessions
        .read()
        .await
        .get(&payload.session_token)
        .copied();
    let Some(account_id) = account_id else {
        render_error(
            res,
            StatusCode::UNAUTHORIZED,
            "session_required",
            "A valid account session is required.",
        );
        return;
    };

    let ticket = create_ticket(
        account_id,
        payload.audience.as_deref().unwrap_or("fun-backend"),
    )
    .await;
    res.render(Json(ticket));
}

#[handler]
async fn profile_me(req: &mut Request, res: &mut Response) {
    let Some(token) = req
        .headers()
        .get("authorization")
        .and_then(|value| value.to_str().ok())
    else {
        render_error(
            res,
            StatusCode::UNAUTHORIZED,
            "session_required",
            "Missing Authorization header.",
        );
        return;
    };
    let session_token = token.strip_prefix("Bearer ").unwrap_or(token);
    let account_id = backend().sessions.read().await.get(session_token).copied();
    let Some(account_id) = account_id else {
        render_error(
            res,
            StatusCode::UNAUTHORIZED,
            "session_required",
            "A valid account session is required.",
        );
        return;
    };
    let account = backend()
        .accounts_by_email
        .read()
        .await
        .values()
        .find(|candidate| candidate.id == account_id)
        .cloned();
    let Some(account) = account else {
        render_error(
            res,
            StatusCode::NOT_FOUND,
            "profile_missing",
            "The session account was not found.",
        );
        return;
    };
    res.render(Json(profile_from_account(&account)));
}

async fn parse_account_request(req: &mut Request, res: &mut Response) -> Option<AccountRequest> {
    match req.parse_json::<AccountRequest>().await {
        Ok(payload) => Some(payload),
        Err(error) => {
            render_error(
                res,
                StatusCode::BAD_REQUEST,
                "invalid_account_request",
                format!("Could not parse account request: {error}"),
            );
            None
        }
    }
}

async fn create_auth_response(account: &AccountRecord, audience: &str) -> AuthResponse {
    let session_token = format!("fun-session-{}", Uuid::new_v4());
    backend()
        .sessions
        .write()
        .await
        .insert(session_token.clone(), account.id);
    let ticket = create_ticket(account.id, audience).await;
    AuthResponse {
        profile: profile_from_account(account),
        session_token,
        ticket,
    }
}

async fn create_ticket(account_id: Uuid, audience: &str) -> BackendTicket {
    let ticket = BackendTicket {
        ticket_id: format!("fun-backend-ticket-{}", Uuid::new_v4()),
        audience: audience.to_owned(),
        account_id,
        expires_unix_ms: unix_ms() + 15 * 60 * 1000,
    };
    backend()
        .tickets
        .write()
        .await
        .insert(ticket.ticket_id.clone(), ticket.clone());
    ticket
}

fn profile_from_account(account: &AccountRecord) -> AccountProfile {
    AccountProfile {
        id: account.id,
        email: account.email.clone(),
        display_name: account.display_name.clone(),
        handle: format!("@{}", account.email.split('@').next().unwrap_or("fun")),
        avatar_url: account.avatar_url.clone(),
    }
}

fn render_error(
    res: &mut Response,
    status: StatusCode,
    error: &'static str,
    message: impl Into<String>,
) {
    res.status_code(status);
    res.render(Json(ErrorResponse {
        error,
        message: message.into(),
    }));
}

fn backend() -> &'static Arc<BackendState> {
    BACKEND.get().expect("backend state initialized")
}

fn normalize_email(email: &str) -> String {
    email.trim().to_ascii_lowercase()
}

fn display_name_from_email(email: &str) -> String {
    email
        .split('@')
        .next()
        .filter(|name| !name.is_empty())
        .unwrap_or("Fun Operator")
        .replace(['.', '_', '-'], " ")
}

fn password_verifier(password: &str) -> Result<String, argon2::password_hash::Error> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
}

fn verify_password(password: &str, verifier: &str) -> bool {
    let Ok(parsed_hash) = PasswordHash::new(verifier) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed_hash)
        .is_ok()
}

fn avatar_data_url(seed: &str) -> String {
    let initials = seed
        .chars()
        .filter(|ch| ch.is_ascii_alphabetic())
        .take(2)
        .collect::<String>()
        .to_ascii_uppercase();
    let label = if initials.is_empty() { "FO" } else { &initials };
    format!(
        "data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' width='96' height='96' viewBox='0 0 96 96'><rect width='96' height='96' rx='48' fill='%23d7a85b'/><text x='48' y='58' text-anchor='middle' font-family='Arial,sans-serif' font-size='28' font-weight='700' fill='%23101316'>{label}</text></svg>"
    )
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or_default()
        .try_into()
        .unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::{password_verifier, verify_password};

    #[test]
    fn password_verifiers_use_argon2id_and_per_account_salts() {
        let first = password_verifier("correct horse battery staple").unwrap();
        let second = password_verifier("correct horse battery staple").unwrap();

        assert!(first.starts_with("$argon2id$"));
        assert!(second.starts_with("$argon2id$"));
        assert_ne!(first, second);
        assert!(verify_password("correct horse battery staple", &first));
        assert!(!verify_password("wrong password", &first));
    }

    #[test]
    fn malformed_password_verifiers_are_rejected() {
        assert!(!verify_password("password", "fun-backend-v1:legacy-sha256"));
    }
}
