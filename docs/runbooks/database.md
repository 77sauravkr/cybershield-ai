# Database trouble

- **CPU above 80%:** open RDS Performance Insights and sort by load. A report or export: let it finish. Always high: turn on `db_read_replica` or use a larger class (a Multi-AZ change interrupts for a minute or two).
- **Too many connections:** the number of backend processes times 20 must stay below the limit. Look for a service that scaled out far, then lower its `max` or use a larger class.
- **Less than 10 GB free:** storage grows on its own; the alarm means it reached its limit. Raise `db_storage_gb`. Check that the monthly partitions are being removed: Platform Admin, System health.
- **Failover:** takes one to two minutes. The API answers `503` and the workers wait. Nothing needs restarting.
- **Lost or damaged data:** [disaster-recovery.md](disaster-recovery.md).

Never connect with the owner or master login to fix data by hand. The application login cannot see across organisations, on purpose. If a data repair is needed, write it as a migration and have it reviewed.
