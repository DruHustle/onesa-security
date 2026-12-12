-- Display names for members, keyed by (tenant, subject). Never matched by email.
-- Apply after 003 as migration owner; runtime cannot bypass RLS.
BEGIN;
CREATE TABLE member_profiles (
  tenant_id VARCHAR(36) NOT NULL REFERENCES organizations(id),
  subject VARCHAR(255) NOT NULL,
  display_name VARCHAR(120) NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (tenant_id, subject)
);
ALTER TABLE member_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE member_profiles FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON member_profiles
  USING (tenant_id = nullif(current_setting('onesa.tenant_id', true), ''))
  WITH CHECK (tenant_id = nullif(current_setting('onesa.tenant_id', true), ''));
GRANT SELECT, INSERT, UPDATE ON member_profiles TO onesa_api;
COMMIT;
