-- Тайный Санта: схема базы данных. Выполните целиком в Supabase → SQL Editor.
create table settings(id int primary key default 1 check(id=1), name text default 'Тайный Санта', "desc" text default '', date date,
  min numeric default 0, max numeric default 0, cur text default '₸', place text default '', rules text default '', max_n int default 0,
  admin uuid, closed boolean default false);
insert into settings(id) values(1);
create table app_secret(code text not null);            -- код приглашения (читается только функциями)
create table profiles(id uuid primary key references auth.users on delete cascade, name text not null, nick text default '', prefs jsonb);
-- wishes: o=владелец, n=название, url, p=цена, cat=категория, pr=приоритет (must/love/idea), d=описание, c=комментарий, imgs=фото, ord=порядок
create table wishes(id uuid primary key default gen_random_uuid(), o uuid not null default auth.uid() references profiles on delete cascade,
  n text not null, url text, p text, cat text, pr text, d text, c text, imgs text[] default '{}', ord bigint default 0);
create table reservations(wish_id uuid primary key references wishes on delete cascade, by uuid not null default auth.uid(), st text not null default 'r');
create table gifts_to(giver uuid primary key references profiles on delete cascade, recipient uuid not null references profiles on delete cascade);
create table questions(id uuid primary key default gen_random_uuid(), to_id uuid not null references profiles on delete cascade,
  asker uuid not null default auth.uid(), q text not null, a text default '', ts bigint default (extract(epoch from now())*1000)::bigint);
create table memories(id uuid primary key default gen_random_uuid(), by uuid not null default auth.uid() references profiles on delete cascade,
  k text, t text, img text, ts bigint default (extract(epoch from now())*1000)::bigint);

create function is_admin() returns boolean language sql security definer stable set search_path=public as
$$ select exists(select 1 from settings where admin=auth.uid()) $$;

alter table settings enable row level security; alter table app_secret enable row level security;
alter table profiles enable row level security; alter table wishes enable row level security;
alter table reservations enable row level security; alter table gifts_to enable row level security;
alter table questions enable row level security; alter table memories enable row level security;

create policy s_read on settings for select to anon, authenticated using(true);
create policy s_upd on settings for update to authenticated using(is_admin()) with check(is_admin());
create policy p_read on profiles for select to authenticated using(true);
create policy p_upd on profiles for update to authenticated using(id=auth.uid()) with check(id=auth.uid());
create policy p_del on profiles for delete to authenticated using(is_admin() and id<>auth.uid());
create policy w_read on wishes for select to authenticated using(true);
create policy w_ins on wishes for insert to authenticated with check(o=auth.uid());
create policy w_upd on wishes for update to authenticated using(o=auth.uid()) with check(o=auth.uid());
create policy w_del on wishes for delete to authenticated using(o=auth.uid());
-- бронь не видна владельцу подарка (защита на уровне базы)
create policy r_read on reservations for select to authenticated using(not exists(select 1 from wishes w where w.id=wish_id and w.o=auth.uid()));
create policy r_ins on reservations for insert to authenticated with check(by=auth.uid() and not exists(select 1 from wishes w where w.id=wish_id and w.o=auth.uid()));
create policy r_upd on reservations for update to authenticated using(by=auth.uid()) with check(by=auth.uid());
create policy r_del on reservations for delete to authenticated using(by=auth.uid());
-- кому дарю: виден только дарителю; после закрытия группы получатель узнаёт своего Санту
create policy g_read on gifts_to for select to authenticated using(giver=auth.uid() or (recipient=auth.uid() and (select closed from settings)));
create policy g_ins on gifts_to for insert to authenticated with check(giver=auth.uid() and recipient<>auth.uid() and not (select closed from settings));
create policy g_upd on gifts_to for update to authenticated using(giver=auth.uid()) with check(giver=auth.uid() and recipient<>auth.uid() and not (select closed from settings));
-- анонимные вопросы: автор (asker) недоступен никому, кроме базы
revoke all on questions from anon, authenticated;
grant insert(to_id,q), update(a), select(id,to_id) on questions to authenticated;
create policy q_ins on questions for insert to authenticated with check(true);
create policy q_sel on questions for select to authenticated using(to_id=auth.uid());
create policy q_upd on questions for update to authenticated using(to_id=auth.uid()) with check(to_id=auth.uid());
create view questions_view as select id,to_id,q,a,ts,(asker=auth.uid()) as mine from questions where asker=auth.uid() or to_id=auth.uid();
grant select on questions_view to authenticated;
create policy m_read on memories for select to authenticated using(true);
create policy m_ins on memories for insert to authenticated with check(by=auth.uid());
create policy m_del on memories for delete to authenticated using(by=auth.uid());

create function create_group(c text, nm text, nk text, g jsonb) returns void language plpgsql security definer set search_path=public as $$
begin
  if auth.uid() is null then raise exception 'Нужно войти'; end if;
  if exists(select 1 from settings where admin is not null) then raise exception 'Группа уже создана'; end if;
  if length(c)<4 then raise exception 'Код должен быть не короче 4 символов'; end if;
  update settings set name=g->>'name', "desc"=g->>'desc', date=nullif(g->>'date','')::date, min=coalesce((g->>'min')::numeric,0),
    max=coalesce((g->>'max')::numeric,0), cur=g->>'cur', place=g->>'place', rules=g->>'rules', max_n=coalesce((g->>'max_n')::int,0), admin=auth.uid() where id=1;
  delete from app_secret; insert into app_secret values(c);
  insert into profiles(id,name,nick) values(auth.uid(),nm,nk);
end $$;
create function join_group(c text, nm text, nk text) returns void language plpgsql security definer set search_path=public as $$
declare m int;
begin
  if auth.uid() is null then raise exception 'Нужно войти'; end if;
  if not exists(select 1 from app_secret where code=c) then raise exception 'Неверный код приглашения'; end if;
  select max_n into m from settings;
  if m>0 and (select count(*) from profiles)>=m and not exists(select 1 from profiles where id=auth.uid()) then raise exception 'Группа уже заполнена'; end if;
  insert into profiles(id,name,nick) values(auth.uid(),nm,nk) on conflict(id) do update set name=excluded.name, nick=excluded.nick;
end $$;
create function get_code() returns text language sql security definer stable set search_path=public as
$$ select code from app_secret where exists(select 1 from profiles where id=auth.uid()) $$;
revoke execute on function create_group, join_group, get_code from public, anon;
grant execute on function create_group, join_group, get_code to authenticated;

-- хранилище фотографий
insert into storage.buckets(id,name,public) values('photos','photos',true) on conflict do nothing;
create policy photos_ins on storage.objects for insert to authenticated
  with check(bucket_id='photos' and (storage.foldername(name))[1]=auth.uid()::text);
