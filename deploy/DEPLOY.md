# Развёртывание Sentinel: WD1 / WD2 / WITNESS + боевой сервер

Схема под текущую инфраструктуру Kabeba:

| Роль в Sentinel | Сервер | Что ставим |
|---|---|---|
| **WD1** (watchdog A, может стать лидером) | `ru-mow-08` | docker-compose: `etcd` + `sentinel-agent` (role: watchdog, Cloudflare-токен) |
| **WD2** (watchdog B, может стать лидером) | `ru-mow-02.infra` | то же самое, role: watchdog |
| **WITNESS** (только голос в кворуме) | `ru-mow-06.infra` | то же самое, role: witness, **без Cloudflare-токена** |
| **WEB** (боевой сервер сайта) | `small-smoke` | **ничего из Sentinel**; только health-эндпоинты `/health/live` и `/health/ready` |

Важное ограничение текущего этапа: **реплики (standby) пока нет**, поэтому Sentinel работает в **режиме мониторинга**: он следит за `small-smoke`, шлёт алерты в Telegram и **не переключает DNS** (переключение возможно только на проверенно-готовый standby; при его отсутствии любое решение упирается в NO_HEALTHY_TARGET — fail-closed). Когда появится второй сервер — см. §9.

Подстановки, отмеченные `<...>`: `<IP_WD1>`, `<IP_WD2>`, `<IP_WITNESS>` — внутренние (NetBird/приватные) адреса узлов; `<IP_WEB>` — публичный IP `small-smoke`; `site.example.com` — домен сайта; `<CF_ZONE_ID>`, `<CF_API_TOKEN>`, `<TG_BOT_TOKEN>`, `<TG_CHAT_ID>`, `<SENTINEL_API_TOKEN>` — секреты.

---

## 0. Предварения (на WD1, WD2, WITNESS)

Docker:

```bash
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker $USER    # затем перелогиниться
docker compose version           # должно вывести версию, не ошибку
```

Взаимная доступность: с каждого из трёх узлов должны открываться два остальных. Проверьте **до** начала:

```bash
# например, на ru-mow-08
nc -zv <IP_WD2> 22 && nc -zv <IP_WITNESS> 22
```

На `small-smoke` ничего не ставим, но нужен SSH-доступ для правки nginx (§8).

Управляющая машина для генерации сертификатов — любой сервер (например WD1), где выполним `git clone`.

## 1. Клонирование репозитория (WD1, WD2, WITNESS)

```bash
git clone https://github.com/kabebon/Sentinel.git ~/Sentinel
cd ~/Sentinel
```

## 2. Firewall (WD1, WD2, WITNESS)

Порты etcd открыты **только** между тремя узлами; API и метрики — только localhost.

На WD1 (замените IP):

```bash
sudo ufw allow from <IP_WD2> to any port 2379:2380 proto tcp
sudo ufw allow from <IP_WITNESS> to any port 2379:2380 proto tcp
sudo ufw allow from <IP_WD1> to any port 2379:2380 proto tcp
sudo ufw allow 22/tcp
sudo ufw enable
```

Аналогично на WD2 и WITNESS (в каждом — правила для двух соседей и для себя). Порты 7500 (control API + веб-дашборд) и 9102 (Prometheus) наружу не открываются вообще — bind на 127.0.0.1, доступ через SSH-туннель.

## 3. Сертификаты etcd (mTLS) — на WD1

```bash
cd ~/Sentinel/deploy
NODES="wd1=<IP_WD1> wd2=<IP_WD2> witness=<IP_WITNESS>" ./gen-etcd-certs.sh
```

Получите `pki/wd1`, `pki/wd2`, `pki/witness` (серверные сертификаты узлов) и общие `pki/client.pem`, `pki/client-key.pem`, `pki/ca.pem`.

Разложить:

```bash
# серверные сертификаты узлов — на свои серверы
ssh root@ru-mow-02.infra "mkdir -p ~/Sentinel/deploy/pki/node" && scp -r pki/wd2/* root@ru-mow-02.infra:~/Sentinel/deploy/pki/node/
ssh root@ru-mow-06.infra "mkdir -p ~/Sentinel/deploy/pki/node" && scp -r pki/witness/* root@ru-mow-06.infra:~/Sentinel/deploy/pki/node/
mkdir -p pki/node && cp pki/wd1/* pki/node/          # свой остаётся на WD1

# клиентские (для агентов) — на все три
for h in ru-mow-08 ru-mow-02.infra ru-mow-06.infra; do
  ssh root@$h "mkdir -p ~/Sentinel/deploy/pki/agent"
  scp pki/ca.pem pki/client.pem pki/client-key.pem root@$h:~/Sentinel/deploy/pki/agent/
done
```

`pki/ca-key.pem` остаётся только на WD1 (подпись будущих сертификатов).

## 4. Сборка образа агента (WD1, WD2, WITNESS)

На каждом сервере:

```bash
cd ~/Sentinel
docker build -f Dockerfile.sentinel -t sentinel:local .
```

(слабым серверам можно собрать один раз на WD1 и привезти: `docker save sentinel:local | ssh root@ru-mow-02.infra 'docker load'`).

## 5. Cloudflare API Token

Cloudflare Dashboard → My Profile → API Tokens → **Create Token** → шаблон **Edit zone DNS**:

- Permissions: `Zone → Zone → Read`, `Zone → DNS → Read`, `Zone → DNS → Edit`
- Zone Resources: `Include → Specific zone → <ваш домен>` (одна зона!)
- Continue → Create → **скопировать токен** (показывается один раз)

`Zone ID` — на странице домена, правая колонка, поле Zone ID. Global API Key не используем.

Токен кладём в `.env` только на WD1 и WD2. WITNESS его не получает принципиально.

## 6. Конфиги агентов

### WD1 (`ru-mow-08`) — `~/Sentinel/deploy/config.yaml`

```yaml
cluster:
  id: kabeba-failover
  member_id: wd1
  role: watchdog
  etcd_endpoints:
    - "https://<IP_WD1>:2379"
    - "https://<IP_WD2>:2379"
    - "https://<IP_WITNESS>:2379"
  etcd_tls:
    ca_file: /etc/sentinel/etcd/ca.pem
    cert_file: /etc/sentinel/etcd/client.pem
    key_file: /etc/sentinel/etcd/client-key.pem
  session_ttl_seconds: 15

targets:
  primary:
    id: small-smoke
    hostname: site.example.com        # домен сайта
    ip: <IP_WEB>                      # публичный IP small-smoke
    port: 443
    health_path: /health/ready
    expected_status: "2xx"
  standby:
    id: standby-future                # заглушка до появления реплики, см. §9
    hostname: site.example.com
    ip: 127.0.0.1
    port: 443
    health_path: /health/ready

health:
  interval_seconds: 5
  timeout_seconds: 3
  failure_threshold: 3
  recovery_threshold: 5
  freshness_seconds: 15
  disagreement_policy: no_failover

failover:
  enabled: false                      # включить true ТОЛЬКО после появления реплики (§9)
  auto_failback: false
  recovery_stability_seconds: 300
  post_switch_cooldown_seconds: 120

cloudflare:
  api_token: ${SENTINEL_CF_API_TOKEN}
  zone_id: ${SENTINEL_CF_ZONE_ID}
  record_name: site.example.com
  manage_a: true
  manage_aaaa: false                  # true, только если у small-smoke есть IPv6
  proxy_mode: preserve_existing
  ttl: 60
  on_drift: alert
  public_dns_resolvers: ["1.1.1.1:53", "8.8.8.8:53"]
  reconcile_interval_seconds: 60

dns_operation:
  timeout_seconds: 10
  retry_attempts: 3
  retry_backoff_seconds: 1
  lock_timeout_seconds: 10

notifications:
  cooldown_seconds: 60
  webhooks:
    - name: telegram-ops
      url: https://api.telegram.org/bot<TG_BOT_TOKEN>/sendMessage
      format: telegram
      # без поля events — доставлять все события

controlapi:
  enabled: true
  listen: "127.0.0.1:7500"
  auth_token: ${SENTINEL_API_TOKEN}
  post_rate_limit_seconds: 5

metrics:
  enabled: true
  listen: "127.0.0.1:9102"

logs:
  level: info
  json: true
```

### WD2 (`ru-mow-02.infra`) — тот же файл, но:

```yaml
cluster:
  member_id: wd2        # role остаётся watchdog
```

### WITNESS (`ru-mow-06.infra`) — тот же файл, но:

```yaml
cluster:
  member_id: witness
  role: witness          # без HTTP-проверок и без Cloudflare-секции вообще
```

Секцию `cloudflare:` у witness **удалить целиком** — он не выполняет DNS-операции, токен ему не нужен, и валидация конфига её не требует.

## 7. `.env` на каждом сервере — `~/Sentinel/deploy/.env`

WD1:

```bash
ETCD_NODE_NAME=wd1
ETCD_ADVERTISE_IP=<IP_WD1>
ETCD_INITIAL_CLUSTER=wd1=https://<IP_WD1>:2380,wd2=https://<IP_WD2>:2380,witness=https://<IP_WITNESS>:2380
ETCD_INITIAL_STATE=new
ETCD_INITIAL_TOKEN=sentinel-kabeba
ETCD_PKI_DIR=./pki/node
AGENT_TLS_DIR=./pki/agent

SENTINEL_CF_API_TOKEN=<CF_API_TOKEN>
SENTINEL_CF_ZONE_ID=<CF_ZONE_ID>
SENTINEL_API_TOKEN=<openssl rand -hex 24 — сгенерировать и СОХРАНИТЬ>
```

WD2 — то же с `ETCD_NODE_NAME=wd2`, `ETCD_ADVERTISE_IP=<IP_WD2>`; WITNESS — `witness`/`<IP_WITNESS>` и **без** `SENTINEL_CF_*` строк.

```bash
chmod 600 .env
```

`ETCD_INITIAL_STATE=new` — только на первом запуске кластера; при добавлении узла позже меняется на `existing` (см. §12).

## 8. Health-эндпоинты на `small-smoke` (боевой сайт)

Sentinel-агенты будут запрашивать `https://site.example.com/health/ready` **напрямую по публичному IP** `small-smoke` с правильными SNI/Host — так же, как реальные пользователи после резолва DNS. На самом `small-smoke` Sentinel не ставится.

Минимальный вариант для nginx (в `server`-блок 443-сайта):

```nginx
location = /health/live {
    access_log off;
    add_header Cache-Control "no-store";
    return 200 "ok\n";
}

location = /health/ready {
    access_log off;
    add_header Cache-Control "no-store";
    # Подставьте реальную проверку: TCP/HTTP доступность backend, БД, Redis.
    # Пример с проксированием на лёгкий endpoint приложения:
    proxy_pass http://127.0.0.1:8080/health/ready;
    proxy_connect_timeout 2s;
    proxy_read_timeout 3s;
}
```

Требования к `/health/ready`: **200** — когда сайт реально работает (backend + БД + критичные зависимости), **503** — когда нет. Без секретов и внутренних адресов в ответе. Без редиректов и кэша.

Проверка ровно так, как будет проверять Sentinel (выполнить с WD1 и WD2):

```bash
curl --resolve site.example.com:443:<IP_WEB> -sS -o /dev/null -w "%{http_code}\n" https://site.example.com/health/ready
# ожидаем 200
curl --resolve site.example.com:443:<IP_WEB> -sS -o /dev/null -w "%{http_code}\n" https://site.example.com/health/live
```

## 9. Режим без реплики: что будет и что делать

Сейчас `failover.enabled: false` — Sentinel работает как **монитор**:

- каждые 5 с оба watchdog проверяют сайт по публичному IP (TCP, TLS-сертификат, статус, тело, латентность);
- при сбоях: `PRIMARY_DEGRADED` → после 3 неудач у обоих чекеров — `NO_HEALTHY_TARGET` + критический алерт в Telegram;
- DNS **никогда не меняется** (переключаться некуда — это fail-closed защита по ТЗ);
- leader election, кворум, дашборд, журнал — работают полноценно, система готова к появлению реплики.

**Когда появится второй сервер (реплика):**

1. Развернуть на нём копию сайта + те же `/health/*`; решить стратегию синхронизации данных (БД/файлы — отдельная задача, DNS failover данные не реплицирует).
2. На WD1 и WD2 поправить `targets.standby` (реальный id/ip/hostname), поставить `failover.enabled: true`, `docker compose restart agent`.
3. Убедиться на дашборде, что standby healthy у обоих чекеров → тестовый failover по согласованному окну.

## 10. Запуск кластера

На всех трёх узлах по очереди (WD1 → WD2 → WITNESS):

```bash
cd ~/Sentinel/deploy
docker compose up -d
docker compose ps          # оба контейнера Up (etcd — healthy)
docker compose logs --tail 30 agent
```

Ожидаемые строки агента на WD1/WD2: `Sentinel agent starting in watchdog mode`; на WITNESS: `witness mode, no health checks are performed`.

Проверка etcd-кластера (на WD1):

```bash
docker exec sentinel-etcd etcdctl \
  --endpoints=https://<IP_WD1>:2379,https://<IP_WD2>:2379,https://<IP_WITNESS>:2379 \
  --cacert=/etc/etcd/pki/ca.pem --cert=/etc/etcd/pki/server.pem --key=/etc/etcd/pki/server-key.pem \
  endpoint status -w table
# все три true, ровно один isLeader=true
```

Проверка агента и статуса:

```bash
curl -s http://127.0.0.1:7500/api/health
# {"ok":true,"quorum":true}
curl -s -H "Authorization: Bearer <SENTINEL_API_TOKEN>" http://127.0.0.1:7500/api/status | python3 -m json.tool | head -40
```

Ожидаемо: `state: PRIMARY_ACTIVE`, `leader: wd1` или `wd2`, в `targets.primary.views` свежие записи от `wd1` и `wd2`.

Веб-дашборд — с рабочей машины:

```bash
ssh -L 7500:127.0.0.1:7500 root@ru-mow-08
# открыть http://127.0.0.1:7500/, ввести SENTINEL_API_TOKEN
```

## 11. Telegram-бот

1. BotFather → `/newbot` → токен вида `123456:ABC-...` → подставить в `<TG_BOT_TOKEN>` в конфигах WD1/WD2.
2. Узнать chat_id: написать боту любое сообщение, затем `curl https://api.telegram.org/bot<TOKEN>/getUpdates` → `"chat":{"id":123456789,...}`. Для группы — добавить бота в группу (id отрицательный).
3. Перезапустить агентов (`docker compose restart agent`); при старте придёт событие `leader_changed` — доставка работает.

## 12. Эксплуатация (шпаргалка)

```bash
T="Authorization: Bearer <SENTINEL_API_TOKEN>"; U=http://127.0.0.1:7500
curl -s -H "$T" $U/api/status | python3 -m json.tool              # полный статус
curl -s -H "$T" "$U/api/events?limit=100" | python3 -m json.tool  # журнал
curl -s http://127.0.0.1:9102/metrics | grep failover_            # метрики

# плановые работы на small-smoke — включить maintenance (авто-действия блокируются)
curl -s -X POST -H "$T" -H "Content-Type: application/json" \
  -d '{"reason":"nginx upgrade","ttl_seconds":1800}' $U/api/maintenance/enable
curl -s -X POST -H "$T" $U/api/maintenance/disable

# вручную починить DNS после внешней правки в Cloudflare-дашборде
curl -s -X POST -H "$T" $U/api/reconcile
```

Обновление агента: `cd ~/Sentinel && git pull && docker compose build agent && docker compose up -d agent` — по узлам по очереди.

Добавление etcd-узла взамен умершего: на живом члене `etcdctl member remove <id>`, затем `etcdctl member add <name> --peer-urls=https://<IP>:2380`, на новом узле `.env` → `ETCD_INITIAL_STATE=existing`, `docker compose up -d`. Снапшот-бэкап: `etcdctl snapshot save snap.db` по cron на одном узле.

## 13. Чек-лист приёмки

- [ ] `endpoint status`: 3/3 узла, ровно один raft-leader
- [ ] `/api/cluster`: `quorum_ok: true`, Sentinel-лидер wd1/wd2
- [ ] `/api/status`: свежие views по `small-smoke` от **обоих** watchdog
- [ ] Telegram: пришло `leader_changed` при старте
- [ ] Дашборд открывается по SSH-туннелю и показывает данные
- [ ] С посторонней машины `nc -zv <IP_WD1> 2379` → **connection refused**
- [ ] `failover.enabled: false`, пока нет реплики
- [ ] `--resolve`-проверка health с WD1 и WD2 возвращает 200

## Известные ограничения текущего этапа

- WD1, WD2 и WITNESS — все в Москве (ru-mow): независимость проверок ограничена общим регионом; полноценная гео-независимость появится при разнесении watchdog по ДЦ.
- До появления реплики автоматическое переключение не активируется принципиально (fail-closed по ТЗ) — Sentinel сейчас монитор + алертинг.
- Репликация данных между сайтами — вне зоны Sentinel; при появлении RU2 требуется отдельная стратегия (БД/файлы/сессии), см. DESIGN.md §14.
