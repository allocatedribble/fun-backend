# Fun Backend

`fun-backend` is the account and hosted web surface for Fun. It is intentionally
separate from the Bevy runtime workspace so account state, hosted Svelte pages,
and future backend tools do not live inside the game runtime checkout.

## Services

- `GET /api/health`
- `POST /api/account/register`
- `POST /api/account/login`
- `POST /api/auth/ticket`
- `GET /api/profile/me`
- `/*path` serves `frontend/dist` with `index.html` fallback after the Svelte
  frontend is built.

## Development

```powershell
cargo run
```

```powershell
cd frontend
npm install
npm run build
```
