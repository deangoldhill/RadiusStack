-- Repair legacy clients enrolled after the original one-time backfill.
-- Linked clients keep their current assignments, including deliberate clones
-- and an original NAS that was intentionally unassigned. Never reissue a leaf.
INSERT INTO radsec_credential_sets (tenant_id,label,serial,common_name,certificate_path,created_at,revoked_at)
SELECT rc.tenant_id,CONCAT('Recovered NAS ',rc.nas_id,' credential ',rc.serial),rc.serial,rc.common_name,rc.certificate_path,rc.issued_at,rc.revoked_at
  FROM radsec_clients rc JOIN nas n ON n.id=rc.nas_id AND n.tenant_id=rc.tenant_id
 WHERE rc.credential_set_id IS NULL
   AND NOT EXISTS (SELECT 1 FROM radsec_credential_sets cs WHERE cs.serial=rc.serial)
ON DUPLICATE KEY UPDATE id=radsec_credential_sets.id;

INSERT INTO radsec_credential_set_nas (credential_set_id,nas_id,assigned_at)
SELECT cs.id,n.id,rc.issued_at
  FROM radsec_clients rc JOIN nas n ON n.id=rc.nas_id AND n.tenant_id=rc.tenant_id
  JOIN radsec_credential_sets cs ON cs.tenant_id=rc.tenant_id AND cs.serial=rc.serial AND cs.common_name=rc.common_name
 WHERE rc.credential_set_id IS NULL
ON DUPLICATE KEY UPDATE assigned_at=radsec_credential_set_nas.assigned_at;

UPDATE radsec_clients rc
 JOIN radsec_credential_sets cs ON cs.tenant_id=rc.tenant_id AND cs.serial=rc.serial AND cs.common_name=rc.common_name
 JOIN radsec_credential_set_nas a ON a.credential_set_id=cs.id AND a.nas_id=rc.nas_id
 JOIN nas n ON n.id=a.nas_id AND n.tenant_id=cs.tenant_id
 SET rc.credential_set_id=cs.id WHERE rc.credential_set_id IS NULL;

-- Historical per-NAS generation and issuer rotation wrote client revocation only.
-- Carry that state into the durable tenant record before NAS cascades can remove it.
UPDATE radsec_credential_sets cs
 JOIN radsec_clients rc ON cs.tenant_id=rc.tenant_id AND cs.serial=rc.serial AND cs.common_name=rc.common_name
 SET cs.revoked_at=rc.revoked_at,cs.revoked_reason='Legacy client revoked'
 WHERE cs.revoked_at IS NULL AND rc.revoked_at IS NOT NULL;
