-- Run in DBeaver on schoolapp (Alt+X)
create table platform_admins (
  id             uuid primary key default gen_random_uuid(),
  full_name      text not null,
  phone          text not null unique,
  password_hash  text not null,
  is_active      boolean not null default true,
  failed_logins  int not null default 0,
  locked_until   timestamptz,
  created_at     timestamptz not null default now()
);

create table platform_audit (
  id         bigint generated always as identity primary key,
  admin_id   uuid not null references platform_admins(id),
  school_id  uuid not null references schools(id),
  action     text not null,
  old_value  text,
  new_value  text,
  at         timestamptz not null default now()
);

-- The app can read platform admins and update only the lockout counters.
-- It can NOT create platform admins, so a bug in the app cannot mint one.
revoke all on platform_admins from app_user;
grant select on platform_admins to app_user;
grant update (failed_logins, locked_until) on platform_admins to app_user;
revoke all on platform_audit from app_user;
grant select, insert on platform_audit to app_user;
