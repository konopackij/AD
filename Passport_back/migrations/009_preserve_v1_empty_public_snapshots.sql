UPDATE presentations
SET status = 'revoked'
WHERE kind = 'public_snapshot'
  AND status <> 'revoked'
  AND (
    allowed_fields @> '["address_line2"]'::jsonb
    OR snapshot ? 'address_line2'
  )
  AND NOT (
    version_no = 1
    AND COALESCE(snapshot->>'address_line2', '') = ''
  );
