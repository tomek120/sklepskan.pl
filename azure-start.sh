#!/bin/sh
set -eu

cd "$(dirname "$0")"
export SKLEPSKAN_PUBLIC=1

# Jeden proces utrzymuje wspólny limit analiz. Pozostałe wątki obsługują stronę.
exec gunicorn --bind "0.0.0.0:${PORT:-8000}" --worker-class gthread \
    --workers 1 --threads 4 --no-control-socket app:app
