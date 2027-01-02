# Roll back a release

**It rolls back alone** when new tasks do not start, or when more than 1% of API requests fail within ten minutes of the switch. You only need this page after that.

```bash
python scripts/deploy_ecs.py cybershield-production <earlier commit id> --skip-migrate
```

The earlier image is still in the registry. The web and API tasks switch after the new set is healthy, usually in a few minutes.

- Within the first ten minutes, "Roll back" on the deployment in the ECS console is faster: the old tasks are still running.
- **Do not run database downgrades.** Every migration only adds, so the earlier version works with the newer database. If a migration itself is the problem, write a new one that fixes it.
- Afterwards run `scripts/smoke.sh`, and revert the commit on `main`, or the next merge brings the fault back.

## Rolling back past the release with migration 011

Secrets saved by that release carry the name of their key, and older versions cannot read them. After a rollback, people who set up two-step sign-in and integrations
saved **since** the release stop working until you go forward again. Everything saved before it is fine, as long as `rewrap-secrets apply` has not been run.
