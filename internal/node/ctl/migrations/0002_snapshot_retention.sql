-- The retention of the backup policy that made a snapshot (wire.Retention), NULL when the policy set none. A host sends
-- it with the commit; reconcile reads it back from retention.json beside commit.json.
ALTER TABLE snapshots ADD COLUMN retention jsonb;
