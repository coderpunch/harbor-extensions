-- SPDX-License-Identifier: Apache-2.0
-- Read-only, before starting any Core or permitting writes on a restored DB.
-- Inputs must come from an independent, complete receiver for this stream.
\set ON_ERROR_STOP on
BEGIN READ ONLY;
SELECT set_config('cp_audit.expected_stream', :'stream', true) AS expected_stream,
       set_config('cp_audit.high_water', :'high_water', true) AS high_water \gset
DO $$
DECLARE
    expected text := current_setting('cp_audit.expected_stream');
    receipt bigint := current_setting('cp_audit.high_water')::bigint;
    checkpoint record;
BEGIN
    SELECT s.stream_id,s.tail,d.ack,d.blocked INTO STRICT checkpoint
        FROM public.cp_audit_stream_v1 s JOIN public.cp_audit_cursor_v1 d USING(singleton);
    IF expected<>checkpoint.stream_id OR receipt<checkpoint.ack OR receipt>checkpoint.tail THEN
        RAISE EXCEPTION 'Inconsistent receiver and restore boundaries. Keep writers offline.';
    END IF;
    IF checkpoint.blocked<>'' OR EXISTS (
           SELECT FROM public.cp_audit_journal_v1 WHERE seq>checkpoint.tail)
       OR (SELECT count(*) FROM public.cp_audit_journal_v1 WHERE seq>checkpoint.ack)
          <> checkpoint.tail-checkpoint.ack THEN
        RAISE EXCEPTION 'Blocked or incomplete journal. Keep writers offline.';
    END IF;
END $$;
SELECT stream_id,tail,ack FROM public.cp_audit_stream_v1 JOIN public.cp_audit_cursor_v1 USING(singleton);
COMMIT;
