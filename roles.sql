-- Run after schema.sql, as the database owner. Change the password.
create role app_user login password 'change-me';
grant usage on schema public to app_user;
grant select, insert, update, delete on all tables in schema public to app_user;
revoke update, delete on audit_log from app_user;
