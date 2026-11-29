# Disposable Authentik rotation rehearsal

Reproduces the 2026-11-25 evidence in `docs/authentik-rotation-contract.md`
against a throwaway Authentik 2026.8.6. It uses synthetic users and tokens
only, listens on `127.0.0.1:19000` only, and never touches production.

```bash
cd scripts/rehearse-authentik-rotation
python3 -c "import secrets; [print(k+'='+secrets.token_urlsafe(32)) for k in ('PG_PASS','AUTHENTIK_SECRET_KEY','AUTHENTIK_BOOTSTRAP_TOKEN','AUTHENTIK_BOOTSTRAP_PASSWORD')]" > .env && chmod 600 .env
docker compose up -d     # wait until /api/v3/core/users/me/ answers 200 with the bootstrap token
python3 -I -B prove_rotator.py .env     # permission-model proof
python3 -I -B e2e_rotate.py ../.. .env  # the real scripts/authentik-rotate.py, end to end
docker compose down -v && rm .env
```

- `prove_rotator.py` shows that a separate account with object permissions
  cannot set another user's token key. This is the original design, now
  superseded; its expected result is 403.
- `e2e_rotate.py` must report `17 passed, 0 failed`. The scheduled path
  checks an early run, a due rotation, and an interruption after the remote
  key change. Recovery uses the saved journal.
