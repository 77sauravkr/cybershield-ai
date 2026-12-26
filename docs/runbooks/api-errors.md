# More than 1% of API requests fail

1. Did a deployment just finish? [Roll back](rollback.md) first, look for the cause later.
2. Open `https://<domain>/api/v1/health`. It names the part that is down: database or Redis.
   - Database: see [database.md](database.md).
   - Redis: check ElastiCache events for a failover (it takes about a minute) and memory use.
3. Find the error in CloudWatch Logs Insights, log group of the application:

```
fields @timestamp, event, path, error, correlation_id
| filter service = "api" and level = "ERROR"
| sort @timestamp desc | limit 50
```

4. One address fails: it is a bug in that page's code. One customer fails: look at their status and limits in Platform Admin.
5. Many `429` answers are not errors. A customer sends more than their plan allows; the events were not accepted and their system must send again.

A customer who saw a server error can read you its reference. It is the `correlation_id` in the log.
