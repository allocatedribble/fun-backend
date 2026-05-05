const host =
  process.env.FUN_BACKEND_WEB_HOST ?? process.env.npm_config_host ?? '127.0.0.1';

if (host === '0.0.0.0' || host === '::') {
  console.error(
    'Refusing to bind the fun-backend web dev server to a non-loopback host.'
  );
  process.exit(1);
}
