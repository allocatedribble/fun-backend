#[tokio::main]
async fn main() -> Result<(), fun_backend::error::BackendError> {
    fun_backend::serve().await
}
