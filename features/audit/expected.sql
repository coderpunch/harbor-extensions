-- SPDX-License-Identifier: Apache-2.0
-- Produce the Events bridge projection for the selected closed interval.
-- Run with psql -XqAt -v ON_ERROR_STOP=1 -v first=N -v last=M -f expected.sql
BEGIN READ ONLY;
SELECT json_strip_nulls(json_build_object(
    'source','audit','type',j.event,
    'occur_at',floor(extract(epoch FROM j.occurred))::bigint,
    'time_unix_nano',(extract(epoch FROM j.occurred)*1000000000)::bigint::text,
    'observed_time_unix_nano',(extract(epoch FROM j.observed)*1000000000)::bigint::text,
    'project_id',j.project_id,'successful',j.success,
    'user_hash',nullif(j.actor_hash,''),'stream_id',s.stream_id,
    'sequence',j.seq::text,'source_id',j.source_id::text,
    'action',nullif(j.action,''),
    'scope_hash',CASE WHEN j.action<>'' THEN j.scope_hash END))
FROM public.cp_audit_journal_v1 j CROSS JOIN public.cp_audit_stream_v1 s
WHERE j.seq BETWEEN :'first'::bigint AND :'last'::bigint ORDER BY j.seq;
COMMIT;
