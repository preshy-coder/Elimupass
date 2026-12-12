-- Multi-school app, PostgreSQL 13+
-- Biometrics stay on the phone. We store only passkey PUBLIC keys.

create table schools (
  id          uuid primary key default gen_random_uuid(),
  name        text not null,
  code        text not null unique,            -- e.g. SCH-4821
  level       text not null check (level in ('junior','senior','both')),
  county      text not null,
  status      text not null default 'pending'
              check (status in ('pending','active','suspended')),
  created_at  timestamptz not null default now()
);

create table users (
  id             uuid primary key default gen_random_uuid(),
  school_id      uuid not null references schools(id),
  role           text not null check (role in ('admin','teacher','bursar','parent')),
  full_name      text not null,
  phone          text not null,
  password_hash  text not null,                -- argon2id or bcrypt
  is_active      boolean not null default true,
  unique (school_id, phone),
  unique (school_id, id)
);

create table passkeys (
  id             uuid primary key default gen_random_uuid(),
  school_id      uuid not null,
  user_id        uuid not null,
  credential_id  bytea not null unique,
  public_key     bytea not null,
  sign_count     bigint not null default 0,
  created_at     timestamptz not null default now(),
  foreign key (school_id, user_id) references users(school_id, id)
);

create table students (
  id         uuid primary key default gen_random_uuid(),
  school_id  uuid not null references schools(id),
  adm_no     text not null,
  full_name  text not null,
  grade      smallint not null check (grade between 7 and 12),
  stream     text,
  unique (school_id, adm_no),
  unique (school_id, id)
);

create table guardians (
  school_id    uuid not null,
  parent_id    uuid not null,
  student_id   uuid not null,
  consent_at   timestamptz,                    -- when consent was given
  can_pick_up  boolean not null default false,
  primary key (parent_id, student_id),
  foreign key (school_id, parent_id)  references users(school_id, id),
  foreign key (school_id, student_id) references students(school_id, id)
);

-- Charges are positive, payments negative; balance = sum(amount)
create table fee_entries (
  id          uuid primary key default gen_random_uuid(),
  school_id   uuid not null,
  student_id  uuid not null,
  amount      numeric(12,2) not null,
  note        text not null,
  created_by  uuid not null,
  created_at  timestamptz not null default now(),
  foreign key (school_id, student_id) references students(school_id, id),
  foreign key (school_id, created_by) references users(school_id, id)
);

create table marks (
  id          uuid primary key default gen_random_uuid(),
  school_id   uuid not null,
  student_id  uuid not null,
  subject     text not null,
  year        smallint not null,
  term        smallint not null check (term between 1 and 3),
  assessment  text not null,                   -- e.g. CAT 1, End term
  score       numeric(5,2) not null check (score between 0 and 100),
  entered_by  uuid not null,
  unique (student_id, subject, year, term, assessment),
  foreign key (school_id, student_id) references students(school_id, id),
  foreign key (school_id, entered_by) references users(school_id, id)
);

create table pickups (
  id            uuid primary key default gen_random_uuid(),
  school_id     uuid not null,
  student_id    uuid not null,
  parent_id     uuid not null,
  confirmed_at  timestamptz not null default now(),
  released_by   uuid,
  foreign key (school_id, student_id)  references students(school_id, id),
  foreign key (school_id, parent_id)   references users(school_id, id),
  foreign key (school_id, released_by) references users(school_id, id)
);

-- Forensic trail: the app should only ever INSERT and SELECT here
create table audit_log (
  id         bigint generated always as identity primary key,
  school_id  uuid not null references schools(id),
  user_id    uuid not null,
  action     text not null,
  record_id  uuid,
  old_value  jsonb,
  new_value  jsonb,
  at         timestamptz not null default now(),
  foreign key (school_id, user_id) references users(school_id, id)
);

-- Row-level security: each request runs, inside a transaction,
--   select set_config('app.school_id', '<uuid>', true);
-- Connect the app as a role that is NOT a superuser and lacks BYPASSRLS.
do $$
declare t text;
begin
  foreach t in array array['users','passkeys','students','guardians',
                           'fee_entries','marks','pickups','audit_log']
  loop
    execute format('alter table %I enable row level security', t);
    execute format('alter table %I force row level security', t);
    execute format($p$create policy same_school on %I
      using (school_id = nullif(current_setting('app.school_id', true), '')::uuid)$p$, t);
  end loop;
end $$;