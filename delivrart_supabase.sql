-- =====================================================================
-- DELIVRART — Base de données Supabase
-- À coller en entier dans Supabase > SQL Editor > New query, puis "Run".
-- Le script peut être relancé sans risque (il ne supprime aucune donnée).
-- =====================================================================

create extension if not exists pgcrypto with schema extensions;

-- ---------------------------------------------------------------------
-- TABLES
-- ---------------------------------------------------------------------
create table if not exists public.profiles (
  id          uuid primary key references auth.users(id) on delete cascade,
  username    text unique not null,
  name        text not null,
  role        text not null default 'vendeur' check (role in ('admin', 'gerant', 'vendeur')),
  active      boolean not null default true,
  created_at  timestamptz not null default now(),
  last_login  timestamptz
);

create table if not exists public.orders (
  id          text primary key,
  data        jsonb not null,
  created_by  uuid default auth.uid() references public.profiles(id) on delete set null,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now()
);

-- 'lists' = articles, livreurs, villes, quartiers (modifiable par toute l'équipe)
-- 'settings' = boutique, devise, modèles WhatsApp (admin et gérant seulement)
create table if not exists public.app_state (
  key         text primary key check (key in ('lists', 'settings')),
  value       jsonb not null,
  updated_at  timestamptz not null default now()
);

create table if not exists public.auth_log (
  id        bigint generated always as identity primary key,
  at        timestamptz not null default now(),
  user_id   uuid default auth.uid(),
  username  text not null,
  event     text not null
);

create sequence if not exists public.order_num_seq;

create or replace function public.dv_touch_updated_at() returns trigger
language plpgsql as $$ begin new.updated_at := now(); return new; end $$;

drop trigger if exists orders_updated_at on public.orders;
create trigger orders_updated_at before update on public.orders
  for each row execute function public.dv_touch_updated_at();
drop trigger if exists app_state_updated_at on public.app_state;
create trigger app_state_updated_at before update on public.app_state
  for each row execute function public.dv_touch_updated_at();

-- ---------------------------------------------------------------------
-- FONCTIONS D'AIDE
-- ---------------------------------------------------------------------
-- Rôle de l'utilisateur connecté (NULL si inconnu ou désactivé)
create or replace function public.dv_role() returns text
language sql stable security definer set search_path = public as $$
  select role from public.profiles where id = auth.uid() and active
$$;

create or replace function public.dv_email(p_username text) returns text
language sql immutable as $$
  -- Un identifiant peut être un simple nom (« fatou ») ou directement une adresse email
  select case when position('@' in p_username) > 0 then lower(trim(p_username))
              else lower(trim(p_username)) || '@delivrart.local' end
$$;

create or replace function public.dv_next_num() returns text
language plpgsql security definer set search_path = public as $$
begin
  if public.dv_role() is null then raise exception 'Accès refusé'; end if;
  return 'CMD-' || lpad(nextval('public.order_num_seq')::text, 4, '0');
end $$;

create or replace function public.dv_touch_login() returns void
language sql security definer set search_path = public as $$
  update public.profiles set last_login = now() where id = auth.uid();
$$;

-- Crée l'utilisateur de connexion (usage interne uniquement)
create or replace function public._dv_insert_auth_user(p_username text, p_name text, p_password text) returns uuid
language plpgsql security definer set search_path = public, extensions as $$
declare
  uid uuid := gen_random_uuid();
  em  text := public.dv_email(p_username);
begin
  insert into auth.users (instance_id, id, aud, role, email, encrypted_password, email_confirmed_at,
                          raw_app_meta_data, raw_user_meta_data, created_at, updated_at,
                          confirmation_token, email_change, email_change_token_new, recovery_token)
  values ('00000000-0000-0000-0000-000000000000', uid, 'authenticated', 'authenticated', em,
          extensions.crypt(p_password, extensions.gen_salt('bf')), now(),
          jsonb_build_object('provider', 'email', 'providers', jsonb_build_array('email')),
          jsonb_build_object('name', p_name, 'username', lower(trim(p_username))),
          now(), now(), '', '', '', '');
  insert into auth.identities (id, user_id, provider_id, identity_data, provider, last_sign_in_at, created_at, updated_at)
  values (gen_random_uuid(), uid, uid::text,
          jsonb_build_object('sub', uid::text, 'email', em, 'email_verified', true),
          'email', now(), now(), now());
  return uid;
end $$;

create or replace function public._dv_check_user(p_username text, p_name text, p_role text, p_exclude uuid) returns void
language plpgsql security definer set search_path = public as $$
begin
  if lower(trim(p_username)) !~ '^([a-z0-9._+-]{3,64}|[a-z0-9._+-]{1,64}@[a-z0-9-]+(\.[a-z0-9-]+)+)$' then
    raise exception 'Identifiant invalide : un nom (lettres, chiffres, point, tiret) ou une adresse email';
  end if;
  if coalesce(trim(p_name), '') = '' then raise exception 'Le nom est obligatoire'; end if;
  if p_role not in ('admin', 'gerant', 'vendeur') then raise exception 'Rôle invalide'; end if;
  if exists (select 1 from public.profiles where username = lower(trim(p_username)) and id is distinct from p_exclude) then
    raise exception 'Cet identifiant est déjà utilisé';
  end if;
end $$;

-- ---------------------------------------------------------------------
-- GESTION DES COMPTES (réservée à l'administrateur)
-- ---------------------------------------------------------------------
-- Premier administrateur : à lancer UNE SEULE FOIS dans le SQL Editor (voir bas du fichier)
create or replace function public.dv_bootstrap_admin(p_username text, p_name text, p_password text) returns text
language plpgsql security definer set search_path = public as $$
declare uid uuid;
begin
  if exists (select 1 from public.profiles where role = 'admin') then
    raise exception 'Un administrateur existe déjà. Utilisez la page Utilisateurs de Delivrart.';
  end if;
  if length(p_password) < 8 then raise exception 'Mot de passe trop court (8 caractères minimum)'; end if;
  perform public._dv_check_user(p_username, p_name, 'admin', null);
  uid := public._dv_insert_auth_user(p_username, p_name, p_password);
  insert into public.profiles (id, username, name, role) values (uid, lower(trim(p_username)), trim(p_name), 'admin');
  return 'Administrateur créé : ' || lower(trim(p_username));
end $$;

create or replace function public.dv_create_user(p_username text, p_name text, p_role text, p_password text) returns uuid
language plpgsql security definer set search_path = public as $$
declare uid uuid;
begin
  if public.dv_role() is distinct from 'admin' then raise exception 'Réservé à l''administrateur'; end if;
  perform public._dv_check_user(p_username, p_name, p_role, null);
  if length(coalesce(p_password, '')) < 6 then raise exception 'Mot de passe trop court (6 caractères minimum)'; end if;
  uid := public._dv_insert_auth_user(p_username, p_name, p_password);
  insert into public.profiles (id, username, name, role) values (uid, lower(trim(p_username)), trim(p_name), p_role);
  insert into public.auth_log (username, event)
    select username, 'A créé @' || lower(trim(p_username)) || ' (' || p_role || ')' from public.profiles where id = auth.uid();
  return uid;
end $$;

create or replace function public.dv_update_user(p_id uuid, p_username text, p_name text, p_role text, p_active boolean, p_password text default null)
returns void
language plpgsql security definer set search_path = public, extensions as $$
declare
  old public.profiles;
  new_username text := lower(trim(p_username));
  pwd_changed boolean := coalesce(p_password, '') <> '';
begin
  if public.dv_role() is distinct from 'admin' then raise exception 'Réservé à l''administrateur'; end if;
  select * into old from public.profiles where id = p_id;
  if not found then raise exception 'Utilisateur introuvable'; end if;
  perform public._dv_check_user(p_username, p_name, p_role, p_id);
  if p_id = auth.uid() and (p_role <> old.role or not p_active) then
    raise exception 'Vous ne pouvez pas retirer vos propres droits';
  end if;
  if old.role = 'admin' and old.active and (p_role <> 'admin' or not p_active)
     and (select count(*) from public.profiles where role = 'admin' and active) <= 1 then
    raise exception 'Il faut garder au moins un administrateur actif';
  end if;
  if pwd_changed and length(p_password) < 6 then raise exception 'Mot de passe trop court (6 caractères minimum)'; end if;

  update public.profiles set name = trim(p_name), username = new_username, role = p_role, active = p_active where id = p_id;
  update auth.users set
    email = public.dv_email(new_username),
    banned_until = case when p_active then null else 'infinity'::timestamptz end,
    encrypted_password = case when pwd_changed then extensions.crypt(p_password, extensions.gen_salt('bf')) else encrypted_password end,
    updated_at = now()
  where id = p_id;
  update auth.identities set identity_data = identity_data || jsonb_build_object('email', public.dv_email(new_username))
  where user_id = p_id and provider = 'email';
  if old.username <> new_username then
    update public.orders set data = jsonb_set(data, '{createdBy}', to_jsonb(new_username)) where data->>'createdBy' = old.username;
  end if;
  -- Déconnecte l'utilisateur de tous ses appareils s'il est désactivé ou si son mot de passe change
  if (not p_active or pwd_changed) and p_id <> auth.uid() then
    delete from auth.sessions where user_id = p_id;
  end if;
  insert into public.auth_log (username, event)
    select username, 'A modifié @' || new_username || case when pwd_changed then ' (mot de passe réinitialisé)' else '' end
           || case when old.active and not p_active then ' (désactivé)' when not old.active and p_active then ' (réactivé)' else '' end
    from public.profiles where id = auth.uid();
end $$;

create or replace function public.dv_delete_user(p_id uuid) returns void
language plpgsql security definer set search_path = public as $$
declare old public.profiles;
begin
  if public.dv_role() is distinct from 'admin' then raise exception 'Réservé à l''administrateur'; end if;
  if p_id = auth.uid() then raise exception 'Vous ne pouvez pas supprimer votre propre compte'; end if;
  select * into old from public.profiles where id = p_id;
  if not found then raise exception 'Utilisateur introuvable'; end if;
  if old.role = 'admin' and old.active and (select count(*) from public.profiles where role = 'admin' and active) <= 1 then
    raise exception 'Il faut garder au moins un administrateur actif';
  end if;
  delete from auth.users where id = p_id;
  insert into public.auth_log (username, event)
    select username, 'A supprimé @' || old.username from public.profiles where id = auth.uid();
end $$;

-- Droits d'exécution : les fonctions internes et l'initialisation ne sont pas appelables depuis le site
revoke all on function public._dv_insert_auth_user(text, text, text) from public, anon, authenticated;
revoke all on function public._dv_check_user(text, text, text, uuid) from public, anon, authenticated;
revoke all on function public.dv_bootstrap_admin(text, text, text) from public, anon, authenticated;
revoke all on function public.dv_create_user(text, text, text, text) from public, anon;
revoke all on function public.dv_update_user(uuid, text, text, text, boolean, text) from public, anon;
revoke all on function public.dv_delete_user(uuid) from public, anon;
revoke all on function public.dv_next_num() from public, anon;
revoke all on function public.dv_touch_login() from public, anon;
grant execute on function public.dv_create_user(text, text, text, text) to authenticated;
grant execute on function public.dv_update_user(uuid, text, text, text, boolean, text) to authenticated;
grant execute on function public.dv_delete_user(uuid) to authenticated;
grant execute on function public.dv_next_num() to authenticated;
grant execute on function public.dv_touch_login() to authenticated;

-- ---------------------------------------------------------------------
-- SÉCURITÉ (Row Level Security) : personne ne lit rien sans être connecté et actif
-- ---------------------------------------------------------------------
alter table public.profiles  enable row level security;
alter table public.orders    enable row level security;
alter table public.app_state enable row level security;
alter table public.auth_log  enable row level security;

drop policy if exists profiles_select on public.profiles;
create policy profiles_select on public.profiles for select to authenticated
  using (public.dv_role() is not null or id = auth.uid());

drop policy if exists orders_select on public.orders;
drop policy if exists orders_insert on public.orders;
drop policy if exists orders_update on public.orders;
drop policy if exists orders_delete on public.orders;
create policy orders_select on public.orders for select to authenticated using (public.dv_role() is not null);
create policy orders_insert on public.orders for insert to authenticated with check (public.dv_role() is not null);
create policy orders_update on public.orders for update to authenticated
  using (public.dv_role() is not null) with check (public.dv_role() is not null);
create policy orders_delete on public.orders for delete to authenticated using (public.dv_role() in ('admin', 'gerant'));

drop policy if exists state_select on public.app_state;
drop policy if exists state_insert on public.app_state;
drop policy if exists state_update on public.app_state;
create policy state_select on public.app_state for select to authenticated using (public.dv_role() is not null);
create policy state_insert on public.app_state for insert to authenticated
  with check ((key = 'lists' and public.dv_role() is not null) or public.dv_role() in ('admin', 'gerant'));
create policy state_update on public.app_state for update to authenticated
  using ((key = 'lists' and public.dv_role() is not null) or public.dv_role() in ('admin', 'gerant'))
  with check ((key = 'lists' and public.dv_role() is not null) or public.dv_role() in ('admin', 'gerant'));

drop policy if exists log_select on public.auth_log;
drop policy if exists log_insert on public.auth_log;
drop policy if exists log_delete on public.auth_log;
create policy log_select on public.auth_log for select to authenticated using (public.dv_role() = 'admin');
create policy log_insert on public.auth_log for insert to authenticated
  with check (user_id = auth.uid() and username = (select username from public.profiles where id = auth.uid()));
create policy log_delete on public.auth_log for delete to authenticated using (public.dv_role() = 'admin');

-- Temps réel : les commandes et les listes se mettent à jour chez tout le monde
do $$
begin
  alter publication supabase_realtime add table public.orders;
exception when duplicate_object then null;
end $$;
do $$
begin
  alter publication supabase_realtime add table public.app_state;
exception when duplicate_object then null;
end $$;

-- ---------------------------------------------------------------------
-- PHOTOS DES PRODUITS (Supabase Storage)
-- Lecture publique (les photos s'affichent dans le site), envoi réservé à l'équipe connectée,
-- suppression réservée à l'admin et au gérant. 2 Mo max par photo (l'app les réduit avant l'envoi).
-- ---------------------------------------------------------------------
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('products', 'products', true, 2097152, array['image/jpeg', 'image/png', 'image/webp'])
on conflict (id) do update set public = true, file_size_limit = excluded.file_size_limit, allowed_mime_types = excluded.allowed_mime_types;

drop policy if exists dv_products_insert on storage.objects;
drop policy if exists dv_products_delete on storage.objects;
create policy dv_products_insert on storage.objects for insert to authenticated
  with check (bucket_id = 'products' and public.dv_role() is not null);
create policy dv_products_delete on storage.objects for delete to authenticated
  using (bucket_id = 'products' and public.dv_role() in ('admin', 'gerant'));

-- =====================================================================
-- DERNIÈRE ÉTAPE (une seule fois) : créer VOTRE compte administrateur.
-- Dans une NOUVELLE requête du SQL Editor, remplacez les 3 valeurs puis "Run" :
--
--   select public.dv_bootstrap_admin('votre.email@gmail.com', 'Votre Nom', 'VotreMotDePasse');
--
-- 1er champ = identifiant de connexion (un nom simple ou votre email), 2e = votre nom affiché.
--
-- Votre mot de passe reste chez vous : ne l'envoyez à personne.
-- Ensuite, tous les autres comptes se créent depuis la page Utilisateurs de Delivrart.
-- =====================================================================
