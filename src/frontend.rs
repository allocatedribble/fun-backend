use salvo::{prelude::*, serve_static::StaticDir};

pub fn router() -> Router {
    Router::with_path("{*path}").get(
        StaticDir::new(["frontend/dist", "frontend"])
            .include_dot_files(false)
            .defaults("index.html")
            .fallback("index.html"),
    )
}
