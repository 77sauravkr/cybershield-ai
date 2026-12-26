# Events are slow, stuck or refused

Normal: scored within five seconds. Page: more than 10,000 waiting for five minutes.

| What you see | Likely cause | Do |
|---|---|---|
| Lag rises, workers are busy | More traffic than workers | They scale on their own up to `max`. Raise `worker-ingest` in `sizes` and apply. One worker handles about 500 events a second |
| Lag rises, workers are idle | Database or Redis is down | [database.md](database.md). Events wait and are not lost |
| "The scheduler stopped reporting" | The `beat` service is down | Restart it. Schedules, escalation and feeds stop without it; detection goes on |
| Redis memory above 75% | A long backlog | Add workers. When Redis is full it refuses new events with `503` and customers' systems must retry |
| Dead letters | Some events hit a bug | See below |

## Dead letters

These events were accepted but could not be processed. They wait in a list of up to 100,000. Run in an API or worker task:

```bash
python -m app.cli dead-letters          # counts by error, stream and organisation
python -m app.cli dead-letters replay   # after the cause is fixed: puts them back in the queue
```

A replay is safe to repeat: an event that is already stored is skipped. The cause is in the logs under `message_dead_lettered`.

More than about 5,000 events a second for long: switch to Kafka with `EVENT_BUS_BACKEND=kafka` and `KAFKA_BOOTSTRAP_SERVERS`, with at least as many partitions as workers. Let the Redis backlog empty first.
