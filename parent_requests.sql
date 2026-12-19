-- Run in DBeaver on the database (Alt+X). Safe to run once.
-- Parents ask to be linked to a child; the school admin approves or rejects.
create table parent_requests (
  id            uuid primary key default gen_random_uuid(),
  school_id     uuid not null references schools(id),
  full_name     text not null,
  phone         text not null,
  password_hash text,                        -- removed as soon as the request is decided
  adm_no        text not null,
  child_name    text not null,               -- what the parent typed, shown to the admin as a check
  consent_at    timestamptz not null default now(),
  status        text not null default 'pending' check (status in ('pending','approved','rejected')),
  decided_by    uuid,
  decided_at    timestamptz,
  created_at    timestamptz not null default now(),
  foreign key (school_id, decided_by) references users(school_id, id)
);

-- the same parent cannot flood the admin with copies of one request
create unique index one_pending_request on parent_requests (school_id, phone, adm_no)
  where status = 'pending';

alter table parent_requests enable row level security;
alter table parent_requests force row level security;
create policy same_school on parent_requests
  using (school_id = nullif(current_setting('app.school_id', true), '')::uuid);

grant select, insert, update on parent_requests to app_user;
