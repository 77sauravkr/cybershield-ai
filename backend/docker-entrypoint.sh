#!/bin/sh
# Secrets Manager hands keys over as environment variables. They move to a private file and leave the environment.
set -eu
umask 077
if [ -n "${JWT_PRIVATE_KEY_PEM:-}" ]; then
  export JWT_PRIVATE_KEY_PEM_PATH=/run/cybershield/jwt_private.pem JWT_PUBLIC_KEY_PEM_PATH=/run/cybershield/jwt_public.pem
  printf '%s\n' "$JWT_PRIVATE_KEY_PEM" >"$JWT_PRIVATE_KEY_PEM_PATH"
  printf '%s\n' "$JWT_PUBLIC_KEY_PEM" >"$JWT_PUBLIC_KEY_PEM_PATH"
  unset JWT_PRIVATE_KEY_PEM JWT_PUBLIC_KEY_PEM
fi
exec "$@"
