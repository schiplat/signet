-- The product name is no longer a stored setting: it follows
-- SIGNET_BRAND_NAME and defaults to "Signet". Drop any override a previous
-- version saved, so upgraded instances revert to the deployment's choice.
DELETE FROM app_settings WHERE key = 'branding.name';
